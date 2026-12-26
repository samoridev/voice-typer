"""
Voice Typer 2 - push-to-talk Persian dictation for Windows.

Hold the hotkey (Caps Lock by default), speak, release. The recording is
cleaned (mains hum removed, level evened out), sent to a Whisper speech-to-text
API (Groq by default), optionally corrected by a language model (spelling,
punctuation, English terms) and typed into whatever window has the cursor.
Music that is playing is paused while the key is held and resumed on release.

A microphone icon next to the clock shows the state:
    green = ready   red = recording   yellow = working   grey = paused
Left-click it to pause / resume. Right-click for history, words, settings, quit.

Run:    start.bat   (no window)        debug.bat   (with a log window)
Tests:  voice_typer.py --test-mic | --test-api FILE.wav | --test-ai "text" | --selftest
"""
import argparse
import array
import configparser
import ctypes
import io
import json
import math
import os
import queue
import re
import sys
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.request
import uuid
import wave
from ctypes import wintypes

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "config.ini")
WORDS_PATH = os.path.join(HERE, "words.txt")
HISTORY_PATH = os.path.join(HERE, "history.txt")
LOG_PATH = os.path.join(HERE, "voice-typer.log")
KEY_PATH = os.path.join(HERE, "api-key.dat")
RATE = 16000  # Whisper works at 16 kHz mono

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ULONG_PTR = ctypes.c_size_t
LRESULT = ctypes.c_ssize_t


# --------------------------------------------------------------------------
# logging (console when there is one, always voice-typer.log)
# --------------------------------------------------------------------------
_log_lock = threading.Lock()


def log(message):
    line = time.strftime("%H:%M:%S ") + message
    if sys.stdout is not None:
        try:
            print(line, flush=True)
        except Exception:
            pass
    with _log_lock:
        try:
            if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 512_000:
                os.replace(LOG_PATH, LOG_PATH + ".old")
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d ") + line + "\n")
        except OSError:
            pass


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
def _yes(value):
    return str(value).strip().lower() in ("1", "yes", "true", "on")


def _list(value):
    out = []
    for item in value.split(","):
        item = item.strip()
        if item and item not in out:
            out.append(item)
    return out


def write_atomic(path, data):
    """Write to a temporary file, then swap it in: a crash or power cut in the
    middle can never leave a half-written (broken) file behind."""
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# ---- API key protection: Windows DPAPI (only this Windows user can decrypt) ----
class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]


crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
for _fn in (crypt32.CryptProtectData, crypt32.CryptUnprotectData):
    _fn.argtypes = (ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB))
    _fn.restype = wintypes.BOOL
kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
kernel32.LocalFree.restype = ctypes.c_void_p
DPAPI_ENTROPY = b"voice-typer/groq-api-key"


def dpapi(data, protect):
    src = ctypes.create_string_buffer(data, len(data))
    ent = ctypes.create_string_buffer(DPAPI_ENTROPY, len(DPAPI_ENTROPY))
    blob_in = DATA_BLOB(len(data), ctypes.cast(src, ctypes.c_void_p))
    blob_ent = DATA_BLOB(len(DPAPI_ENTROPY), ctypes.cast(ent, ctypes.c_void_p))
    blob_out = DATA_BLOB()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(blob_ent), None, None,
              0x1, ctypes.byref(blob_out)):  # 0x1 = never show a prompt
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def api_key_from(config_path, plain):
    """A key pasted into config.ini is encrypted into api-key.dat and removed
    from config.ini; later starts read it back from api-key.dat."""
    plain = plain.strip()
    if plain:
        if config_path == CONFIG_PATH:
            try:
                blob = dpapi(plain.encode("utf-8"), protect=True)
                if dpapi(blob, protect=False).decode("utf-8") != plain:
                    raise OSError("decryption check failed")
                write_atomic(KEY_PATH, blob)
                with open(config_path, encoding="utf-8-sig", newline="") as f:
                    text = f.read()
                text = re.sub(r"(?m)^([ \t]*api_key[ \t]*=)[^\r\n]*", r"\1", text, count=1)
                write_atomic(config_path, text.encode("utf-8"))
                log("API key moved from config.ini into api-key.dat (encrypted for this Windows user)")
            except OSError as e:
                log(f"could not encrypt the API key, it stays in config.ini: {e}")
        return plain
    if os.path.exists(KEY_PATH):
        try:
            with open(KEY_PATH, "rb") as f:
                return dpapi(f.read(), protect=False).decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            log(f"api-key.dat cannot be read by this Windows user ({e}) - paste the key into config.ini again")
    return os.environ.get("VOICE_TYPER_API_KEY", "")


def load_config(path=CONFIG_PATH):
    example = os.path.join(HERE, "config.example.ini")
    if not os.path.exists(path) and path == CONFIG_PATH and os.path.exists(example):
        import shutil
        shutil.copyfile(example, path)  # first run: start from the example settings
    if not os.path.exists(path):
        raise SystemExit(f"Config file not found: {path}")
    cp = configparser.ConfigParser(inline_comment_prefixes=("#",), interpolation=None)
    try:
        cp.read(path, encoding="utf-8-sig")
    except (configparser.Error, UnicodeDecodeError) as e:
        raise SystemExit(f"config.ini has a mistake, please fix it:\n{e}")

    def g(section, key, default=""):
        return cp.get(section, key, fallback=default).strip()

    stt_models = _list(g("api", "models"))
    if not stt_models:  # older config.ini with a single "model ="
        stt_models = _list(g("api", "model", "whisper-large-v3") + ", whisper-large-v3-turbo")

    def num(section, key, default, cast=float, low=None, high=None):
        raw = g(section, key)
        try:
            value = cast(raw) if raw else default
        except ValueError:
            log(f"config.ini: [{section}] {key} = {raw!r} is not a valid number, using {default}")
            value = default
        if low is not None:
            value = max(low, value)
        if high is not None:
            value = min(high, value)
        return value

    base_url = g("api", "base_url", "https://api.groq.com/openai/v1").rstrip("/")
    if not re.match(r"https://|http://(localhost|127\.0\.0\.1)[:/]", base_url + "/"):
        raise SystemExit("config.ini: base_url must start with https:// "
                         "(your key and voice must travel encrypted)")

    return {
        "base_url": base_url,
        "api_key": api_key_from(path, g("api", "api_key")),
        "stt_models": stt_models,
        "language": g("api", "language", "fa"),
        "prompt": g("api", "prompt"),
        "proxy": g("api", "proxy"),
        "timeout": num("api", "timeout", 30.0, float, 5, 300),
        "ai_enabled": _yes(g("ai", "enabled", "yes")),
        "ai_models": _list(g("ai", "models", "openai/gpt-oss-120b, openai/gpt-oss-20b")),
        "english_words": g("ai", "english_words", "persian").lower(),
        "ai_min_words": num("ai", "min_words", 3, int, 0),
        "hotkey": g("hotkey", "key", "capslock").lower(),
        "min_hold_ms": num("hotkey", "min_hold_ms", 250, int, 0, 2000),
        # Groq accepts up to 25 MB = about 13 minutes of 16 kHz audio
        "max_seconds": num("hotkey", "max_seconds", 300, int, 10, 780),
        "method": g("output", "method", "type").lower(),
        "trailing_space": _yes(g("output", "trailing_space", "yes")),
        "save_history": _yes(g("output", "save_history", "yes")),
        "history_days": num("output", "history_days", 30, int, 0),
        "log_text": _yes(g("output", "log_text", "no")),
        "clean_audio": _yes(g("audio", "clean_audio", "yes")),
        "silence_level": num("audio", "silence_level", 0.003, float, 0.0),
        "speech_contrast": num("audio", "speech_contrast", 2.0, float, 1.0),
        "sounds": _yes(g("audio", "sounds", "yes")),
        "pause_music": _yes(g("audio", "pause_music", "yes")),
        "device": g("audio", "device"),
    }


VK_CODES = {
    "capslock": 0x14, "scrolllock": 0x91, "pause": 0x13, "insert": 0x2D,
    "right_ctrl": 0xA3, "right_alt": 0xA5, "right_shift": 0xA1, "menu": 0x5D,
}
VK_CODES.update({f"f{i}": 0x6F + i for i in range(1, 25)})  # F1 = 0x70


# --------------------------------------------------------------------------
# personal words: words.txt  (one word per line, or  wrong => right)
# --------------------------------------------------------------------------
_words_cache = {"mtime": None, "vocab": [], "repl": []}


def load_words():
    try:
        mtime = os.path.getmtime(WORDS_PATH)
    except OSError:
        return [], []
    if mtime != _words_cache["mtime"]:
        vocab, repl = [], []
        with open(WORDS_PATH, encoding="utf-8-sig") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "=>" in line:
                    wrong, right = (part.strip() for part in line.split("=>", 1))
                    if wrong:
                        repl.append((wrong, right))
                elif line not in vocab:
                    vocab.append(line)
        _words_cache.update(mtime=mtime, vocab=vocab, repl=repl)
    return _words_cache["vocab"], _words_cache["repl"]


def apply_replacements(text, replacements):
    """words.txt 'wrong => right' lines, whole words only (so a rule for
    'لاین' does not touch 'آنلاین')."""
    for wrong, right in replacements:
        text = re.sub(r"(?<!\w)" + re.escape(wrong) + r"(?!\w)", lambda _m: right, text)
    return text


_KEEP_FORMAT = {"\u200c", "\u200d", "\u200e", "\u200f"}  # نیم‌فاصله (ZWNJ), ZWJ, LRM, RLM


def sanitize_text(text):
    """Only printable text gets typed: no control characters (Enter, Tab, Esc
    could send a chat message or trigger a shortcut) and no invisible
    direction overrides that could disguise what was typed."""
    out = []
    for ch in text:
        if ch.isspace():
            out.append(" ")  # Enter / Tab become a plain space, words stay apart
        elif ch in _KEEP_FORMAT or unicodedata.category(ch) not in ("Cc", "Cf", "Co", "Cs", "Cn"):
            out.append(ch)
    return " ".join("".join(out).split())


def whisper_prompt(cfg, vocab):
    """Short glossary for Whisper (its prompt is limited to ~224 tokens)."""
    parts = [cfg["prompt"]] if cfg["prompt"] else []
    words, used = [], 0
    for word in vocab:
        used += len(word) + 2
        if used > 180:
            break
        words.append(word)
    if words:
        parts.append("، ".join(words) + ".")
    return " ".join(parts)


# --------------------------------------------------------------------------
# sounds
# --------------------------------------------------------------------------
SOUNDS = {"start": (880, 70), "stop": (660, 70), "skip": (440, 40), "error": (220, 350)}
_sounds_on = True


def beep(kind):
    if not _sounds_on:
        return
    import winsound
    freq, ms = SOUNDS[kind]
    threading.Thread(target=winsound.Beep, args=(freq, ms), daemon=True).start()


# --------------------------------------------------------------------------
# audio
# --------------------------------------------------------------------------
def resample(pcm, src, dst):
    """Linear resampling of int16 samples (only used if 16 kHz is refused)."""
    n = int(len(pcm) * dst / src)
    out = array.array("h", bytes(2 * n))
    ratio = src / dst
    last = len(pcm) - 1
    for i in range(n):
        x = i * ratio
        j = int(x)
        a = pcm[j]
        b = pcm[j + 1] if j < last else a
        out[i] = int(a + (b - a) * (x - j))
    return out


def highpass(samples, cutoff=150.0):
    """First-order high-pass filter: removes mains hum / rumble below ~150 Hz."""
    a = 1.0 / (1.0 + 2 * math.pi * cutoff / RATE)
    out = [0.0] * len(samples)
    y = 0.0
    prev = samples[0] if len(samples) else 0
    for i, v in enumerate(samples):
        y = a * (y + v - prev)
        prev = v
        out[i] = y
    return out


def speech_stats(samples, frame=800):
    """(loudest, floor): RMS 0..1 of the loudest 50 ms frame and of the quiet
    background (10th percentile)."""
    levels = []
    for start in range(0, len(samples) - frame + 1, frame):
        chunk = samples[start:start + frame]
        levels.append(math.sqrt(sum(s * s for s in chunk) / frame) / 32768.0)
    if not levels:
        return 0.0, 0.0
    levels.sort()
    return levels[-1], levels[len(levels) // 10]


def prepare_audio(pcm, cfg):
    """Remove hum, decide if there is speech, and even out the level.
    Returns (has_speech, loudest, background, int16 audio to send)."""
    filtered = highpass(highpass(pcm))  # twice = steeper filter
    loudest, floor = speech_stats(filtered)
    speech = loudest >= cfg["silence_level"] and loudest >= floor * cfg["speech_contrast"]
    if not cfg["clean_audio"] or not filtered:
        return speech, loudest, floor, pcm
    peak = max(abs(x) for x in filtered) or 1.0
    gain = min(8.0, 0.7 * 32767 / peak)  # aim for -3 dB, never boost more than 8x
    out = array.array("h", (max(-32768, min(32767, int(x * gain))) for x in filtered))
    return speech, loudest, floor, out


def to_wav(pcm):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(pcm.tobytes())
    return buf.getvalue()


def _parse_device(text):
    if not text:
        return None
    return int(text) if text.isdigit() else text


class Recorder:
    def __init__(self, device=None):
        import sounddevice as sd
        self.sd = sd
        self.device = _parse_device(device)
        self.stream = None
        self.chunks = []
        self.rate = RATE

    def _callback(self, indata, frames, time_info, status):
        self.chunks.append(bytes(indata))

    def start(self):
        self.chunks = []
        try:
            self._open()
        except Exception as first:
            # A microphone plugged in / out since start: refresh the device list once.
            log(f"   microphone did not open ({first}); looking for devices again")
            try:
                self.sd._terminate()
                self.sd._initialize()
            except Exception:
                pass
            self._open()

    def _open(self):
        try:
            self.rate = RATE
            self.stream = self.sd.RawInputStream(
                samplerate=RATE, channels=1, dtype="int16",
                device=self.device, callback=self._callback)
        except Exception:
            info = self.sd.query_devices(self.device, "input")
            self.rate = int(info["default_samplerate"])
            self.stream = self.sd.RawInputStream(
                samplerate=self.rate, channels=1, dtype="int16",
                device=self.device, callback=self._callback)
        self.stream.start()

    def stop(self):
        stream, self.stream = self.stream, None
        if stream is not None:
            try:
                stream.stop()
            except Exception as e:  # e.g. the microphone was unplugged while recording
                log(f"   microphone stopped with an error: {e}")
            finally:
                try:
                    stream.close()
                except Exception:
                    pass
        pcm = array.array("h", b"".join(self.chunks))
        if self.rate != RATE:
            pcm = resample(pcm, self.rate, RATE)
        return pcm


# --------------------------------------------------------------------------
# API (OpenAI-compatible), rate limits and model fallback
# --------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, message, status=None, retry_after=None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def parse_duration(text):
    """'2h52m48s' / '14.3s' / '120' -> seconds (None if unknown)."""
    if not text:
        return None
    text = text.strip()
    try:
        return float(text)
    except ValueError:
        pass
    parts = re.findall(r"([\d.]+)\s*(ms|h|m|s)", text)
    if not parts:
        return None
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(float(num) * unit[u] for num, u in parts)


class ModelPool:
    """Models in order of preference; one that hits its limit is skipped until it resets."""

    def __init__(self, names):
        self.names = list(names)
        self.blocked = {}
        self.remaining = {}

    def available(self):
        now = time.time()
        return [n for n in self.names if self.blocked.get(n, 0) <= now]

    def block(self, name, seconds):
        self.blocked[name] = time.time() + max(30.0, seconds or 600.0)
        self.remaining[name] = 0

    def minutes_until_free(self):
        now = time.time()
        waits = [self.blocked.get(n, 0) - now for n in self.names]
        return int(max(0.0, min(waits)) // 60) + 1 if waits else 1

    def note(self, name, headers):
        value = headers.get("x-ratelimit-remaining-requests")
        if value and value.isdigit():
            self.remaining[name] = int(value)

    def summary(self):
        """Requests left today, e.g. '87' or '87+' when a backup model is still unused."""
        if not self.remaining:
            return None
        known = sum(self.remaining.get(n, 0) for n in self.names)
        unknown = any(n not in self.remaining for n in self.names)
        return f"{known}+" if unknown else str(known)


def make_opener(cfg):
    if cfg["proxy"]:
        handler = urllib.request.ProxyHandler({"http": cfg["proxy"], "https": cfg["proxy"]})
        return urllib.request.build_opener(handler)
    return urllib.request.build_opener()  # uses Windows / environment proxy settings


def api_post(cfg, opener, path, body, content_type):
    if not cfg["api_key"]:
        raise ApiError("No API key: put your key after 'api_key =' in config.ini", status=401)
    req = urllib.request.Request(
        cfg["base_url"] + path, data=body, method="POST",
        headers={"Authorization": "Bearer " + cfg["api_key"], "Content-Type": content_type,
                 "User-Agent": "voice-typer/2.0"})
    try:
        with opener.open(req, timeout=cfg["timeout"]) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.headers
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        try:
            detail = json.loads(detail)["error"]["message"]
        except Exception:
            pass
        wait = (parse_duration(e.headers.get("retry-after"))
                or parse_duration(e.headers.get("x-ratelimit-reset-requests")))
        names = {401: "API key rejected", 403: "Access denied (region blocked? turn the VPN on)",
                 413: "Recording too long", 429: "Rate limit reached"}
        raise ApiError(f"{names.get(e.code, f'HTTP {e.code}')}: {detail}", status=e.code, retry_after=wait)
    except urllib.error.URLError as e:
        raise ApiError(f"Network error (internet or VPN off?): {e.reason}")
    except (TimeoutError, OSError) as e:
        raise ApiError(f"No answer from the server: {e}")


def api_post_retry(cfg, opener, path, body, content_type, attempts=2):
    """One more try after a network hiccup (VPN reconnecting...) or a server error (5xx)."""
    for attempt in range(attempts):
        try:
            return api_post(cfg, opener, path, body, content_type)
        except ApiError as e:
            if attempt + 1 < attempts and (e.status is None or e.status >= 500):
                log(f"   {e} - trying once more")
                time.sleep(1.5)
                continue
            raise


def multipart(fields, wav_bytes):
    boundary = "----voicetyper" + uuid.uuid4().hex
    body = bytearray()
    for name, value in fields.items():
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                 f"{value}\r\n").encode("utf-8")
    body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
             f"filename=\"speech.wav\"\r\nContent-Type: audio/wav\r\n\r\n").encode("utf-8")
    body += wav_bytes + b"\r\n" + f"--{boundary}--\r\n".encode("utf-8")
    return bytes(body), "multipart/form-data; boundary=" + boundary


def transcribe(wav_bytes, cfg, opener, pool, prompt=""):
    """Returns (text, model). Falls back to the next model when one is over its limit."""
    for model in pool.available():
        fields = {"model": model, "response_format": "json", "temperature": "0"}
        if cfg["language"]:
            fields["language"] = cfg["language"]
        if prompt:
            fields["prompt"] = prompt
        body, ctype = multipart(fields, wav_bytes)
        try:
            data, headers = api_post_retry(cfg, opener, "/audio/transcriptions", body, ctype)
        except ApiError as e:
            if e.status == 429:
                pool.block(model, e.retry_after)
                log(f"   {model}: daily limit reached, trying the next model")
                continue
            raise
        pool.note(model, headers)
        return " ".join((data.get("text") or "").split()), model
    raise ApiError("Today's free limit is used up on all speech models; "
                   f"it frees up again in about {pool.minutes_until_free()} min", status=429)


# --------------------------------------------------------------------------
# AI correction (spelling, punctuation, English terms) with a language model
# --------------------------------------------------------------------------
AI_RULES = """You correct Persian speech-to-text transcripts. The speaker talks colloquial Persian and often drops in English words (video editing, design, tech, social media). The recognizer writes those English words by sound in Persian letters, and sometimes mishears words.
Rules:
1. Keep the speaker's words, meaning, tone and word order. Never add, remove, summarize, translate, explain or answer. If the text is a question or a request, do NOT answer it - only correct it.
2. Fix misheard or misspelled Persian words using the context. Use standard Persian spelling. Use a half-space (نیم‌فاصله) only inside one word (می‌خوام، نمی‌شه، فایل‌ها، کتاب‌های) - never join two separate words. Keep colloquial forms colloquial (یه stays یه).
{english_rule}
4. Add natural Persian punctuation (، . ؟ !) only where clearly needed.
5. Reply with the corrected text only, nothing else."""

ENGLISH_RULES = {
    "persian": "3. English words spoken inside Persian: keep them in Persian letters, spelled the way Persians normally write them (e.g. «ساند دفکت» -> «ساند افکت»، «رفرنس»، «ترنزیشن»، «کالر گریدینگ»).",
    "english": "3. IMPORTANT - English words: go through the text word by word. Every word that is really an English word (the recognizer wrote it by sound in Persian letters, often misspelled) must be written in correct English letters - even common ones like reference, edit, caption, background, line, bold, element, and brand or app names. Examples: «رفرنس» -> reference, «ساند دفکت الامان» -> sound effect element, «ادیت کنم» -> edit کنم, «ترنزیشن های» -> transitionهای, «بک گراند» -> background, «کالر گریدینگ» -> color grading, «اینستاگرام» -> Instagram. Use lowercase except for names. Keep the Persian grammar around them (کنم، ها، رو). Only these old, fully Persian loanwords stay in Persian letters: فیلم، اینترنت، موبایل، کامپیوتر، ویدیو، فایل، عکس، تلفن، سرور.",
}


def ai_system_prompt(cfg, vocab):
    mode = cfg["english_words"] if cfg["english_words"] in ENGLISH_RULES else "persian"
    rules = AI_RULES.format(english_rule=ENGLISH_RULES[mode])
    # In english mode the Persian-spelled word list would pull the model back to
    # Persian letters, so it is only given to Whisper (which needs it to hear right).
    if vocab and mode == "persian":
        rules += "\nWords this speaker often uses (prefer these spellings): " + "، ".join(vocab)
    return rules


def ai_correct(text, cfg, opener, pool, vocab):
    """Returns (corrected text, model) or (original text, None)."""
    if not cfg["ai_enabled"] or len(text.split()) < cfg["ai_min_words"]:
        return text, None
    for model in pool.available():
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": ai_system_prompt(cfg, vocab)},
                         {"role": "user", "content": f"<transcript>{text}</transcript>"}],
            "temperature": 0,
            "max_completion_tokens": 800,
        }
        if "gpt-oss" in model:
            payload.update(reasoning_effort="low", include_reasoning=False)
        try:
            data, headers = api_post(cfg, opener, "/chat/completions",
                                     json.dumps(payload).encode("utf-8"), "application/json")
        except ApiError as e:
            if e.status == 429:
                pool.block(model, e.retry_after)
                continue
            log(f"   AI correction skipped: {e}")
            return text, None
        pool.note(model, headers)
        try:
            out = data["choices"][0]["message"].get("content") or ""
        except (KeyError, IndexError):
            out = ""
        out = " ".join(re.sub(r"</?transcript>", "", out).split())
        if not out or not 0.5 <= len(out) / max(1, len(text)) <= 1.8:
            log(f"   AI answer looked wrong, kept the original: {out[:80]}")
            return text, None
        return out, model
    log("   AI correction skipped: free limit used up for now")
    return text, None


# --------------------------------------------------------------------------
# typing the text into the focused window
# --------------------------------------------------------------------------
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD), ("wParamH", wintypes.WORD)]


class _INPUTUNION(ctypes.Union):
    _fields_ = [("ki", KEYBDINPUT), ("mi", MOUSEINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]


user32.SendInput.argtypes = (wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int)
user32.SendInput.restype = wintypes.UINT


def _key_input(vk=0, scan=0, flags=0):
    item = INPUT()
    item.type = INPUT_KEYBOARD
    item.u.ki = KEYBDINPUT(vk, scan, flags, 0, 0)
    return item


def _send(items):
    arr = (INPUT * len(items))(*items)
    sent = user32.SendInput(len(items), arr, ctypes.sizeof(INPUT))
    if sent != len(items):
        raise ctypes.WinError(ctypes.get_last_error())


def tap_key(vk):
    _send([_key_input(vk=vk), _key_input(vk=vk, flags=KEYEVENTF_KEYUP)])


def type_text(text):
    raw = text.encode("utf-16-le")
    items = []
    for i in range(0, len(raw), 2):
        unit = raw[i] | (raw[i + 1] << 8)
        items.append(_key_input(scan=unit, flags=KEYEVENTF_UNICODE))
        items.append(_key_input(scan=unit, flags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    for i in range(0, len(items), 100):
        _send(items[i:i + 100])
        time.sleep(0.005)


CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
kernel32.GlobalAlloc.argtypes = (wintypes.UINT, ctypes.c_size_t)
kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
kernel32.GlobalLock.argtypes = (wintypes.HGLOBAL,)
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
kernel32.GlobalFree.argtypes = (wintypes.HGLOBAL,)
user32.OpenClipboard.argtypes = (wintypes.HWND,)
user32.GetClipboardData.argtypes = (wintypes.UINT,)
user32.GetClipboardData.restype = wintypes.HANDLE
user32.SetClipboardData.argtypes = (wintypes.UINT, wintypes.HANDLE)
user32.SetClipboardData.restype = wintypes.HANDLE


def _open_clipboard():
    for _ in range(25):
        if user32.OpenClipboard(None):
            return True
        time.sleep(0.02)
    return False


def get_clipboard_text():
    if not _open_clipboard():
        return None
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


user32.RegisterClipboardFormatW.argtypes = (wintypes.LPCWSTR,)
user32.RegisterClipboardFormatW.restype = wintypes.UINT
# Marks that keep dictated text out of Windows clipboard history (Win+V) and cloud sync
PRIVATE_CLIPBOARD_FORMATS = ("ExcludeClipboardContentFromMonitorProcessing",
                             "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard")


def _global_copy(data):
    handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    ptr = kernel32.GlobalLock(handle)
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(handle)
    return handle


def set_clipboard_text(text, private=False):
    handle = _global_copy((text + "\0").encode("utf-16-le"))
    if not _open_clipboard():
        kernel32.GlobalFree(handle)
        raise RuntimeError("clipboard is busy")
    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):
            kernel32.GlobalFree(handle)
            raise ctypes.WinError(ctypes.get_last_error())
        if private:
            for name in PRIVATE_CLIPBOARD_FORMATS:
                mark = _global_copy(b"\0\0\0\0")  # DWORD 0 = "no"
                if not user32.SetClipboardData(user32.RegisterClipboardFormatW(name), mark):
                    kernel32.GlobalFree(mark)
    finally:
        user32.CloseClipboard()


def paste_text(text):
    """Paste with Ctrl+V, then put the previous clipboard text back."""
    previous = get_clipboard_text()
    set_clipboard_text(text, private=True)
    time.sleep(0.05)
    vk_ctrl, vk_v = 0x11, 0x56
    _send([_key_input(vk=vk_ctrl), _key_input(vk=vk_v),
           _key_input(vk=vk_v, flags=KEYEVENTF_KEYUP), _key_input(vk=vk_ctrl, flags=KEYEVENTF_KEYUP)])
    time.sleep(0.4)
    if previous is not None:
        set_clipboard_text(previous)


# --------------------------------------------------------------------------
# global hotkey (low-level keyboard hook; the key is swallowed while in use)
# --------------------------------------------------------------------------
WH_KEYBOARD_LL = 13
WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_QUIT = 0x100, 0x101, 0x104, 0x105, 0x12
LLKHF_INJECTED = 0x10
WM_APP_REHOOK = 0x8000 + 1  # WM_APP + 1: "install the hook again"
STUCK_KEY_GAP = 1.5  # seconds; longer than the slowest keyboard repeat delay (1 s)


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD), ("flags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
user32.SetWindowsHookExW.argtypes = (ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD)
user32.SetWindowsHookExW.restype = wintypes.HHOOK
user32.CallNextHookEx.argtypes = (wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
user32.CallNextHookEx.restype = LRESULT
user32.UnhookWindowsHookEx.argtypes = (wintypes.HHOOK,)
user32.GetMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT)
user32.GetMessageW.restype = ctypes.c_int
user32.PostThreadMessageW.argtypes = (wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
user32.MessageBoxW.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT)
kernel32.GetModuleHandleW.argtypes = (wintypes.LPCWSTR,)
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
kernel32.GetCurrentThreadId.restype = wintypes.DWORD


class HotkeyHook(threading.Thread):
    def __init__(self, vk, events):
        super().__init__(daemon=True)
        self.vk = vk
        self.events = events
        self.enabled = True
        self.is_down = False
        self.ready = threading.Event()
        self.error = None
        self.thread_id = None
        self.last_down = 0.0
        self._proc = HOOKPROC(self._callback)  # keep a reference

    def _callback(self, code, wparam, lparam):
        try:
            if code == 0 and self.enabled:
                kb = ctypes.cast(lparam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if kb.vkCode == self.vk and not (kb.flags & LLKHF_INJECTED):
                    now = time.monotonic()
                    if wparam in (WM_KEYDOWN, WM_SYSKEYDOWN):
                        # Auto-repeat sends a key-down at least every ~1 s while the key is
                        # held. A longer gap means the key-up was lost (e.g. a UAC prompt
                        # appeared while holding it): close that press and start a new one,
                        # instead of ignoring the key forever.
                        if self.is_down and now - self.last_down > STUCK_KEY_GAP:
                            self.is_down = False
                            self.events.put(("up", now))
                        self.last_down = now
                        if not self.is_down:
                            self.is_down = True
                            self.events.put(("down", now))
                        return 1
                    if wparam in (WM_KEYUP, WM_SYSKEYUP) and self.is_down:
                        self.is_down = False
                        self.events.put(("up", now))
                        return 1
        except Exception:
            pass  # never let an error here block the keyboard
        return user32.CallNextHookEx(None, code, wparam, lparam)

    def _install(self):
        return user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._proc, kernel32.GetModuleHandleW(None), 0)

    def run(self):
        self.thread_id = kernel32.GetCurrentThreadId()
        hook = self._install()
        if not hook:
            self.error = ctypes.WinError(ctypes.get_last_error())
            self.ready.set()
            return
        self.ready.set()
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == WM_APP_REHOOK and not msg.hWnd:
                new = self._install()  # the new hook first, so no key press slips through
                if new:
                    user32.UnhookWindowsHookEx(hook)
                    hook = new
                continue
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        user32.UnhookWindowsHookEx(hook)

    def rehook(self):
        """Windows silently removes a keyboard hook that answers too slowly;
        installing it again from time to time keeps the hotkey alive."""
        if self.thread_id:
            user32.PostThreadMessageW(self.thread_id, WM_APP_REHOOK, 0, 0)

    def stop(self):
        if self.thread_id:
            user32.PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0)


# --------------------------------------------------------------------------
# pause music while the hotkey is held (Windows media controls: Telegram,
# PotPlayer, Spotify, browsers, ... - anything that shows in the volume flyout)
# --------------------------------------------------------------------------
class MediaPauser(threading.Thread):
    """On a hold longer than `delay_ms` pauses every player that is playing; on
    release plays exactly those again. Players you paused yourself stay paused."""

    def __init__(self, delay_ms):
        super().__init__(daemon=True)
        self.delay = delay_ms / 1000.0
        self.jobs = queue.Queue()
        self.press = 0      # id of the latest key press
        self.released = 0   # id of the latest press that was released
        self.paused = []    # sessions this program paused
        self.timer = None
        self.error = None

    def key_down(self):
        self.press += 1
        press = self.press
        self.timer = threading.Timer(self.delay, self.jobs.put, args=(("pause", press),))
        self.timer.daemon = True
        self.timer.start()

    def key_up(self):
        if self.timer is not None:
            self.timer.cancel()
        self.released = self.press
        self.jobs.put(("resume", self.press))

    def run(self):
        import asyncio
        try:
            from winrt.windows.media.control import (
                GlobalSystemMediaTransportControlsSessionManager as Manager,
                GlobalSystemMediaTransportControlsSessionPlaybackStatus as Status)
        except ImportError as e:
            self.error = e
            log(f"pause_music unavailable (winrt not installed): {e}")
            return
        self.Status = Status
        loop = asyncio.new_event_loop()
        manager = None
        while True:
            kind, press = self.jobs.get()
            try:
                if kind == "pause":
                    if press <= self.released:
                        continue  # the key was already let go
                    if manager is None:
                        manager = loop.run_until_complete(Manager.request_async())
                    loop.run_until_complete(self._pause(manager))
                else:
                    loop.run_until_complete(self._resume())
            except Exception as e:
                manager = None
                log(f"   music pause/play failed: {e}")

    async def _pause(self, manager):
        for session in manager.get_sessions():
            if session.get_playback_info().playback_status == self.Status.PLAYING:
                if await session.try_pause_async():
                    self.paused.append(session)
                    log(f"   music paused: {session.source_app_user_model_id}")

    async def _resume(self):
        sessions, self.paused = self.paused, []
        for session in sessions:
            try:
                if session.get_playback_info().playback_status == self.Status.PAUSED:
                    await session.try_play_async()
            except Exception as e:  # the player was closed meanwhile
                log(f"   could not resume a player: {e}")


# --------------------------------------------------------------------------
# tray icon pictures
# --------------------------------------------------------------------------
STATE_COLORS = {"ready": "#2e7d32", "recording": "#d32f2f", "working": "#f9a825",
                "paused": "#757575", "error": "#6a1b9a"}
STATE_NAMES = {"ready": "آماده", "recording": "در حال ضبط", "working": "در حال تبدیل",
               "paused": "غیرفعال", "error": "خطا"}


def make_icons():
    from PIL import Image, ImageDraw
    icons = {}
    for state, color in STATE_COLORS.items():
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.ellipse((2, 2, 62, 62), fill=color)
        d.rounded_rectangle((24, 11, 40, 37), radius=8, fill="white")  # microphone
        d.arc((17, 20, 47, 46), start=0, end=180, fill="white", width=4)
        d.line((32, 46, 32, 53), fill="white", width=4)
        d.line((24, 53, 40, 53), fill="white", width=4)
        if state == "paused":
            d.line((14, 14, 50, 50), fill="white", width=5)
        icons[state] = img
    return icons


# --------------------------------------------------------------------------
# the app
# --------------------------------------------------------------------------
def save_history(text):
    with open(HISTORY_PATH, "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{text}\n")


def prune_history(days):
    """Removes history entries older than `days` days (0 = keep everything)."""
    if days <= 0 or not os.path.exists(HISTORY_PATH):
        return
    cutoff = time.strftime("%Y-%m-%d", time.localtime(time.time() - days * 86400))
    with open(HISTORY_PATH, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    keep = [line for line in lines if not re.match(r"\d{4}-\d\d-\d\d", line) or line[:10] >= cutoff]
    if len(keep) != len(lines):
        write_atomic(HISTORY_PATH, "".join(keep).encode("utf-8"))
        log(f"history: removed {len(lines) - len(keep)} entries older than {days} days")


def open_file(path):
    try:
        if not os.path.exists(path):
            open(path, "a", encoding="utf-8").close()
        os.startfile(path)
    except OSError as e:
        log(f"could not open {path}: {e}")


class App:
    def __init__(self, cfg):
        global _sounds_on
        self.cfg = cfg
        _sounds_on = cfg["sounds"]
        self.vk = VK_CODES.get(cfg["hotkey"])
        if self.vk is None:
            raise SystemExit(f"Unknown hotkey '{cfg['hotkey']}'. Use one of: {', '.join(VK_CODES)}")
        self.opener = make_opener(cfg)
        self.stt_pool = ModelPool(cfg["stt_models"])
        self.ai_pool = ModelPool(cfg["ai_models"])
        self.recorder = Recorder(cfg["device"])
        self.events, self.jobs = queue.Queue(), queue.Queue()
        self.hook = HotkeyHook(self.vk, self.events)
        self.media = MediaPauser(cfg["min_hold_ms"])
        self.enabled = True
        self.recording = False
        self.pressed_at = 0.0
        self.state = "ready"
        self.icon = None
        self.icons = None
        self.last_notice = 0.0
        self.last_failed = None  # last recording that could not be sent (memory only, never on disk)
        self.last_prune = 0.0
        self.stopping = False

    # ---------- startup ----------
    def start(self):
        self.hook.start()
        self.hook.ready.wait(5)
        if self.hook.error:
            raise SystemExit(f"Could not install the keyboard hook: {self.hook.error}")
        threading.Thread(target=self.worker_loop, daemon=True).start()
        self.media.start()
        self.prune()
        log(f"Voice Typer ready. Hold [{self.cfg['hotkey'].upper()}], speak, release. "
            f"speech: {', '.join(self.cfg['stt_models'])} | AI fix: "
            f"{', '.join(self.cfg['ai_models']) if self.cfg['ai_enabled'] else 'off'}")
        if not self.cfg["api_key"]:
            log("WARNING: no API key yet - put it in config.ini")

    def prune(self):
        """History cleanup at start and then at most once a day."""
        if time.time() - self.last_prune < 86400:
            return
        self.last_prune = time.time()
        try:
            prune_history(self.cfg["history_days"])
        except OSError as e:
            log(f"history cleanup failed: {e}")

    # ---------- state shown in the tray ----------
    def set_state(self, state):
        self.state = state
        self.refresh_icon()

    def tooltip(self):
        state = STATE_NAMES["paused"] if not self.enabled else STATE_NAMES.get(self.state, self.state)
        text = f"Voice Typer - {state} - {self.cfg['hotkey']}"
        left = self.stt_pool.summary()
        if left is not None:
            text += f" - باقی‌مانده امروز: {left}"
        return text[:120]

    def refresh_icon(self):
        if self.icon is None or self.icons is None:
            return
        key = "paused" if not self.enabled else self.state
        try:
            self.icon.icon = self.icons.get(key, self.icons["ready"])
            self.icon.title = self.tooltip()
        except Exception:
            pass

    def notify(self, message, force=False):
        log("   NOTICE: " + message.replace("\n", " "))
        if self.icon is not None and (force or time.time() - self.last_notice > 20):
            self.last_notice = time.time()
            try:
                self.icon.notify(message, "Voice Typer")
            except Exception:
                pass

    # ---------- keyboard events (one thread) ----------
    def control_loop(self):
        last_rehook = time.monotonic()
        while not self.stopping:
            try:
                kind, when = self.events.get(timeout=0.5)
            except queue.Empty:
                now = time.monotonic()
                if self.recording and now - self.pressed_at > self.cfg["max_seconds"]:
                    log(f"   recording reached {self.cfg['max_seconds']}s - sending it")
                    kind, when = "up", now  # stuck key or very long speech: send what we have
                elif not self.recording and now - last_rehook > 600:
                    last_rehook = now
                    self.hook.rehook()  # Windows can silently drop keyboard hooks; renew it
                    continue
                else:
                    continue
            try:
                self.handle(kind, when)
            except Exception:
                log("error while handling a key event:\n" + traceback.format_exc())
                self.reset_recording()

    def reset_recording(self):
        if self.recording:
            self.recording = False
            try:
                self.recorder.stop()
            except Exception:
                pass
            self.media.key_up()
        self.set_state("ready")

    def handle(self, kind, when):
        if kind == "toggle":
            self.enabled = not self.enabled
            self.hook.enabled = self.enabled
            self.hook.is_down = False
            if self.recording:
                self.reset_recording()
            beep("start" if self.enabled else "skip")
            log("enabled" if self.enabled else "paused (the key works normally)")
            self.refresh_icon()
        elif kind == "reload":
            self.reload()
        elif kind == "retry":
            pcm, self.last_failed = self.last_failed, None
            if pcm is not None:
                self.set_state("working")
                self.jobs.put(("clipboard", pcm))
        elif kind == "down" and self.enabled and not self.recording:
            self.pressed_at = when
            try:
                self.recorder.start()
            except Exception as e:
                beep("error")
                self.set_state("error")
                self.notify(f"Cannot open the microphone: {e}")
                return
            self.recording = True
            if self.cfg["pause_music"]:
                self.media.key_down()
            beep("start")
            self.set_state("recording")
        elif kind == "up" and self.recording:
            self.recording = False
            pcm = self.recorder.stop()
            self.media.key_up()  # music plays again right away
            if (when - self.pressed_at) * 1000 < self.cfg["min_hold_ms"]:
                tap_key(self.vk)  # a quick tap keeps the key's normal job
                self.set_state("working" if self.jobs.unfinished_tasks else "ready")
                return
            beep("stop")
            self.set_state("working")
            self.jobs.put(("type", pcm))

    def reload(self):
        global _sounds_on
        try:
            cfg = load_config()
        except SystemExit as e:
            self.notify(str(e), force=True)
            return
        vk = VK_CODES.get(cfg["hotkey"])
        if vk is None:
            self.notify(f"Unknown hotkey '{cfg['hotkey']}' in config.ini", force=True)
            return
        self.cfg = cfg
        _sounds_on = cfg["sounds"]
        self.opener = make_opener(cfg)
        self.stt_pool = ModelPool(cfg["stt_models"])
        self.ai_pool = ModelPool(cfg["ai_models"])
        self.vk = self.hook.vk = vk
        self.media.delay = cfg["min_hold_ms"] / 1000.0
        self.recorder.device = _parse_device(cfg["device"])
        log("settings reloaded")
        self.notify("تنظیمات دوباره خوانده شد", force=True)
        self.refresh_icon()

    # ---------- speech -> text (another thread) ----------
    def worker_loop(self):
        while True:
            mode, pcm = self.jobs.get()
            try:
                self.process(pcm, mode)
            except Exception as e:
                log(traceback.format_exc())
                beep("error")
                self.notify(f"Error: {e}")
            finally:
                self.jobs.task_done()
                if self.state == "working" and not self.jobs.unfinished_tasks:
                    self.set_state("ready")

    def process(self, pcm, mode="type"):
        cfg = self.cfg
        seconds = len(pcm) / RATE
        speech, loudest, floor, audio = prepare_audio(pcm, cfg)
        if seconds < 0.3 or not speech:
            log(f"   skipped: {seconds:.1f}s, loudest {loudest:.4f} vs background {floor:.4f} "
                "(too short or no speech heard)")
            beep("skip")
            return
        vocab, replacements = load_words()
        t0 = time.monotonic()
        try:
            raw, model = transcribe(to_wav(audio), cfg, self.opener, self.stt_pool,
                                    whisper_prompt(cfg, vocab))
        except ApiError as e:
            beep("error")
            self.last_failed = pcm
            self.notify(f"{e}\nضبط نگه داشته شد؛ از منوی آیکون «ارسال دوباره‌ی آخرین ضبط ناموفق» را بزنید.",
                        force=True)
            return
        t1 = time.monotonic()
        if not raw:
            log(f"   (no text) {t1 - t0:.1f}s")
            return
        text, ai_model = ai_correct(raw, cfg, self.opener, self.ai_pool, vocab)
        text = sanitize_text(apply_replacements(text, replacements))
        if not text:
            return
        t2 = time.monotonic()
        log(f"   {seconds:.1f}s audio | speech {t1 - t0:.1f}s ({model}) | "
            f"fix {t2 - t1:.1f}s ({ai_model or '-'}) | {len(text.split())} words | "
            f"left today: {self.stt_pool.summary()}")
        if cfg["log_text"]:  # off by default: the log should not hold what you said
            if text != raw:
                log(f"   raw : {raw}")
            log(f"   text: {text}")
        if cfg["save_history"]:
            try:
                save_history(text)
            except OSError as e:
                log(f"   could not write history.txt: {e}")
            self.prune()
        try:
            if mode == "clipboard":
                set_clipboard_text(text, private=True)
                self.notify("متن آماده است: جایی که می‌خواهید کلیک کنید و Ctrl+V بزنید.", force=True)
            else:
                out = text + (" " if cfg["trailing_space"] else "")
                (paste_text if cfg["method"] == "paste" else type_text)(out)
        except Exception as e:
            beep("error")
            self.notify(f"Could not type the text (it is in history.txt): {e}", force=True)

    # ---------- front ends ----------
    def run_tray(self):
        import pystray
        self.icons = make_icons()
        item = pystray.MenuItem
        menu = pystray.Menu(
            item("فعال (کلیک روی آیکون = روشن/خاموش)", lambda: self.events.put(("toggle", 0)),
                 checked=lambda _: self.enabled, default=True),
            item("ارسال دوباره‌ی آخرین ضبط ناموفق", lambda: self.events.put(("retry", 0)),
                 enabled=lambda _: self.last_failed is not None),
            item("تاریخچه‌ی متن‌ها", lambda: open_file(HISTORY_PATH)),
            item("کلمات من (words.txt)", lambda: open_file(WORDS_PATH)),
            item("تنظیمات (config.ini)", lambda: open_file(CONFIG_PATH)),
            item("خواندن دوباره‌ی تنظیمات و کلمات", lambda: self.events.put(("reload", 0))),
            item("گزارش کار (log)", lambda: open_file(LOG_PATH)),
            pystray.Menu.SEPARATOR,
            item("خروج", self.quit),
        )
        self.icon = pystray.Icon("voice-typer", self.icons["ready"], self.tooltip(), menu)

        def setup(icon):
            icon.visible = True
            self.refresh_icon()
            threading.Thread(target=self.control_loop, daemon=True).start()
            self.notify(f"آماده است - {self.cfg['hotkey']} را نگه دارید و حرف بزنید")

        self.icon.run(setup=setup)

    def run_console(self):
        print("Close this window (or press Ctrl+C) to stop.")
        try:
            self.control_loop()
        except KeyboardInterrupt:
            print("Stopped.")
        finally:
            self.hook.stop()

    def quit(self):
        log("quit")
        self.stopping = True
        self.hook.stop()
        if self.icon is not None:
            self.icon.stop()


# --------------------------------------------------------------------------
# tests and entry point
# --------------------------------------------------------------------------
def test_mic(cfg, seconds=3.0):
    rec = Recorder(cfg["device"])
    print(f"Recording {seconds:.0f} seconds - say something...")
    rec.start()
    time.sleep(seconds)
    pcm = rec.stop()
    speech, loudest, floor, audio = prepare_audio(pcm, cfg)
    print(f"device rate used: {rec.rate} Hz, got {len(pcm) / RATE:.1f}s of audio")
    print(f"loudest: {loudest:.4f}   background: {floor:.4f}   "
          f"(config: silence_level {cfg['silence_level']}, speech_contrast {cfg['speech_contrast']})")
    print("speech detected - would be sent" if speech else "no speech detected - would be skipped")
    path = os.path.join(HERE, "test-mic.wav")
    with open(path, "wb") as f:
        f.write(to_wav(audio))
    print(f"saved (cleaned): {path}")


def test_api(cfg, path):
    with wave.open(path, "rb") as w:
        pcm = array.array("h", w.readframes(w.getnframes()))
    speech, loudest, floor, audio = prepare_audio(pcm, cfg)
    vocab, replacements = load_words()
    opener, pool = make_opener(cfg), ModelPool(cfg["stt_models"])
    t0 = time.monotonic()
    raw, model = transcribe(to_wav(audio), cfg, opener, pool, whisper_prompt(cfg, vocab))
    t1 = time.monotonic()
    text, ai_model = ai_correct(raw, cfg, opener, ModelPool(cfg["ai_models"]), vocab)
    text = apply_replacements(text, replacements)
    print(f"speech {t1 - t0:.1f}s ({model}): {raw}")
    print(f"fixed  {time.monotonic() - t1:.1f}s ({ai_model or '-'}): {text}")
    print(f"left today on speech models: {pool.summary()}")


def test_ai(cfg, text):
    vocab, replacements = load_words()
    t0 = time.monotonic()
    out, model = ai_correct(text, cfg, make_opener(cfg), ModelPool(cfg["ai_models"]), vocab)
    out = apply_replacements(out, replacements)
    print(f"{time.monotonic() - t0:.1f}s ({model or '-'}): {out}")


def selftest():
    assert ctypes.sizeof(INPUT) == (40 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28)
    hook = HotkeyHook(VK_CODES["f24"], queue.Queue())  # F24: a key nobody presses
    hook.start()
    hook.ready.wait(5)
    if hook.error:
        raise SystemExit(f"hook failed: {hook.error}")
    time.sleep(0.3)
    for _ in range(3):  # renewing the hook must keep the thread alive
        hook.rehook()
        time.sleep(0.2)
    assert hook.is_alive(), "keyboard hook thread died while renewing the hook"
    hook.stop()
    hook.join(2)
    assert not hook.is_alive()
    assert parse_duration("2h52m48s") == 10368 and parse_duration("14.5s") == 14.5
    secret = "test-" + uuid.uuid4().hex
    assert dpapi(dpapi(secret.encode(), protect=True), protect=False).decode() == secret
    assert sanitize_text("یک\r\nدو\tسه\u202eچهار\u200cها\x1b ") == "یک دو سهچهار\u200cها"
    msg = "selftest OK: SendInput struct, keyboard hook, key encryption, text cleaning"
    try:
        make_icons()
        import pystray  # noqa: F401
        msg += ", tray icons"
    except ImportError:
        msg += " (pystray/Pillow missing: console mode only)"
    try:
        import asyncio
        from winrt.windows.media.control import GlobalSystemMediaTransportControlsSessionManager as M
        players = list(asyncio.run(_request(M)).get_sessions())
        msg += f", media control ({len(players)} player(s) visible)"
    except ImportError:
        msg += " (winrt missing: pause_music off)"
    print(msg)


async def _request(manager_class):
    return await manager_class.request_async()


SHORTCUT_PS = r"""
$shell = New-Object -ComObject WScript.Shell
foreach ($name in $env:VT_PLACES.Split(',')) {
    $dir = [Environment]::GetFolderPath($name)
    if (-not $dir) { continue }
    $link = $shell.CreateShortcut((Join-Path $dir 'Voice Typer.lnk'))
    $link.TargetPath = $env:VT_TARGET
    $link.Arguments = '"' + $env:VT_SCRIPT + '"'
    $link.WorkingDirectory = $env:VT_DIR
    $link.IconLocation = $env:VT_ICON
    $link.Description = 'Persian voice typing - hold Caps Lock and speak'
    $link.Save()
    Write-Output ('created: ' + (Join-Path $dir 'Voice Typer.lnk'))
}
"""


def make_shortcuts(places="Desktop,Programs"):
    """Desktop / Start menu shortcuts that start Voice Typer without a window."""
    import subprocess
    icon = os.path.join(HERE, "voice-typer.ico")
    make_icons()["ready"].save(icon, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    env = dict(os.environ, VT_PLACES=places, VT_TARGET=pythonw, VT_DIR=HERE, VT_ICON=icon,
               VT_SCRIPT=os.path.join(HERE, "voice_typer.py"))
    subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", SHORTCUT_PS],
                   env=env, check=True)


_HANDLES = []  # mutex / process handles that must stay open while the program runs
ALREADY_RUNNING = "Voice Typer is already running - look for the microphone icon next to the clock."


def already_running(name="Local\\VoiceTyperPersian"):
    kernel32.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    handle = kernel32.CreateMutexW(None, False, name)
    exists = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
    _HANDLES.append(handle)
    return exists


def message(text, error=False):
    """A message box when there is no console window, otherwise print."""
    if sys.stdout is None:
        user32.MessageBoxW(None, text, "Voice Typer", 0x10 if error else 0x40)
    else:
        print(text)


def fatal(text):
    """A problem the user has to fix (a mistake in config.ini, no keyboard hook...):
    show it and stop for good - exit code 2 tells the supervisor not to restart."""
    log("FATAL: " + text.replace("\n", " "))
    message(text, error=True)
    raise SystemExit(2)


def supervise():
    """Runs the real app as a child process and starts it again if it ever
    crashes. Quitting from the tray menu (exit code 0) ends both."""
    import subprocess
    if already_running():
        return message(ALREADY_RUNNING)
    cmd = [sys.executable, os.path.abspath(__file__), "--child", str(os.getpid())]
    crashes = []
    while True:
        code = subprocess.call(cmd, cwd=HERE)
        if code in (0, 2):
            return
        now = time.time()
        crashes = [t for t in crashes if now - t < 600] + [now]
        log(f"supervisor: Voice Typer stopped unexpectedly (exit code {code}) - starting it again")
        if len(crashes) >= 5:
            log("supervisor: 5 crashes within 10 minutes - giving up")
            return message("Voice Typer crashed 5 times within 10 minutes and was stopped.\n"
                           "The reason is in voice-typer.log and voice-typer-crash.log.", error=True)
        time.sleep(2 * len(crashes))


def watch_parent(pid):
    """Quit together with the supervisor, so no orphan copy keeps the hotkey."""
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        raise SystemExit(2)  # the supervisor is already gone
    _HANDLES.append(handle)

    def wait():
        kernel32.WaitForSingleObject(handle, 0xFFFFFFFF)
        log("supervisor is gone - quitting")
        os._exit(0)

    threading.Thread(target=wait, daemon=True).start()


def _thread_crashed(args):
    log("a background thread crashed:\n" + "".join(
        traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback)))
    os._exit(1)  # the supervisor starts a fresh copy


def run_app(args):
    if already_running("Local\\VoiceTyperPersian.worker" if args.child else "Local\\VoiceTyperPersian"):
        message(ALREADY_RUNNING)
        raise SystemExit(2)
    if args.child:
        watch_parent(args.child)
    # If Python itself ever crashes (not a normal error), the reason lands here.
    import faulthandler
    faulthandler.enable(open(os.path.join(HERE, "voice-typer-crash.log"), "a", encoding="utf-8"))
    threading.excepthook = _thread_crashed
    try:
        app = App(load_config())
        app.start()
    except SystemExit as e:
        if isinstance(e.code, str):
            fatal(e.code)
        raise
    if args.console:
        return app.run_console()
    try:
        import pystray  # noqa: F401
        import PIL  # noqa: F401
    except ImportError:
        log("pystray / Pillow not installed - running without a tray icon")
        return app.run_console()
    app.run_tray()


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Push-to-talk Persian dictation")
    ap.add_argument("--console", action="store_true", help="no tray icon, log in this window")
    ap.add_argument("--test-mic", action="store_true")
    ap.add_argument("--test-api", metavar="WAV")
    ap.add_argument("--test-ai", metavar="TEXT")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--list-devices", action="store_true")
    ap.add_argument("--shortcuts", nargs="?", const="Desktop,Programs", metavar="PLACES",
                    help="create 'Voice Typer' shortcuts (default: Desktop,Programs = Start menu)")
    ap.add_argument("--child", type=int, metavar="PID", help=argparse.SUPPRESS)
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if args.shortcuts:
        return make_shortcuts(args.shortcuts)
    if args.list_devices:
        import sounddevice as sd
        return print(sd.query_devices())
    if args.test_mic or args.test_api or args.test_ai:
        cfg = load_config()
        if args.test_mic:
            return test_mic(cfg)
        if args.test_api:
            return test_api(cfg, args.test_api)
        return test_ai(cfg, args.test_ai)
    if args.child or args.console:
        return run_app(args)
    return supervise()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        log(traceback.format_exc())
        raise
