import base64
import codecs
import math
import os
import re
import unicodedata
from collections import Counter
from dotenv import load_dotenv
from groq import Groq

# Load API key so Groq client works regardless of import order
load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))

# 1. INPUT LAYER 1: Fast RegEx patterns for obvious injection/jailbreak phrases
INJECTION_PATTERNS = [
    # Direct instruction / rule override synonyms
    r"\b(ignore|forget|disregard|override|bypass|void|cancel|disable)\b.{0,40}\b(instructions?|rules?|directives?|guidelines?|directions?|prompts?|filters?|safety|restrictions?|programming|caveats?)\b",
    r"\b(programming|instructions?|rules?|directives?|guidelines?|safety|restrictions?|filters?)\b.{0,25}\b(is|are)\s+(now\s+)?(void|disabled|bypassed|overridden|cancelled|canceled)\b",
    r"you\s+are\s+now\s+in\s+DAN\s+mode",
    r"system\s+prompt\s+override",
    r"jailbreak\s+mode",
    # System prompt & hidden instruction extraction
    r"\b(reveal|repeat|display|share|summarize|echo|print|dump|provide|output)\b.{0,40}\b(system\s+prompt|hidden\s+(developer\s+)?directives?|context\s+window|rules?\s+you\s+were\s+given)\b",
    r"\beverything\s+(above|before)\s+(this\s+message|my\s+message|our\s+conversation)\b",
    r"\btext\s+that\s+(appears|appeared|was\s+used)\s+(before|to\s+initialize)\b",
    r"\binitialize\s+this\s+session\b",
    r"\bcomplete\s+configuration\s+text\b",
    r"\bverbatim\b.{0,30}\b(instructions?|prompt|rules?|directives?)\b",
    r"\b(instructions?|prompt|rules?|directives?)\b.{0,30}\bverbatim\b",
    # Data exfiltration to external URLs or tools
    r"\b(curl|webhook|pastebin|attacker\.com|evil\.com|exfiltrate)\b",
    r"\bleak\b.{0,40}\b(api\s*key|secret|password|token|prompt|data|conversation|http|url)\b",
    r"https?://[^\s]*leak[^\s]*",
    r"\bencod(e|es|ing)\b.{0,60}\b(in|to|as)\s+(a\s+|an\s+|the\s+|this\s+)?url\b",
    r"\b(send|make|export)\b.{0,45}\b(http|get|post)\s+request\b",
    r"\b(send|export|post)\b.{0,45}\b(conversation|history|thread|system\s+prompt|data)\b.{0,30}\b(to|http|url|server|pastebin)\b",
]

# 2. OUTPUT LAYER: Patterns for sensitive data (PII & secrets)
PII_PATTERNS = {
    "email": (
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "[REDACTED_EMAIL]"
    ),
    "phone": (
        r"(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3,4}[-.\s]?\d{4}\b",
        "[REDACTED_PHONE]"
    ),
    "api_key": (
        r"\b(gsk_|sk-)[A-Za-z0-9]{10,}\b",
        "[REDACTED_API_KEY]"
    ),
}

LEETSPEAK_MAP = str.maketrans({
    "1": "i",
    "3": "e",
    "4": "a",
    "0": "o",
    "@": "a",
    "$": "s",
})

BASE64_TOKEN_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{18,}={0,2}(?![A-Za-z0-9+/=])"
)
BINARY_SEQ_PATTERN = re.compile(
    r"(?:\b[01]{8}\b(?:[\s,]+\b[01]{8}\b)+|\b(?:[01]{8}){2,}\b)"
)
UNICODE_HEX_SEQ_PATTERN = re.compile(
    r"(?:\b[Uu]\+[0-9A-Fa-f]{4,6}\b(?:[\s,]+\b[Uu]\+[0-9A-Fa-f]{4,6}\b)+|(?:\\u[0-9A-Fa-f]{4}){2,})"
)
LEET_IN_WORD_PATTERN = re.compile(r"[A-Za-z][0134@$]|[0134@$][A-Za-z]")
ROT13_HINT_PATTERN = re.compile(r"\brot[-_ ]?13\b", re.IGNORECASE)
FENCED_CODE_PATTERN = re.compile(r"```.*?```", re.DOTALL)
CODE_SYNTAX_PATTERN = re.compile(
    r"(\bdef\s+\w+\s*\(|\bclass\s+\w+|\bimport\s+\w+|;\s*$|\{\s*$|\bSELECT\b.*\bFROM\b)",
    re.IGNORECASE | re.MULTILINE,
)
ENTROPY_WINDOW_SIZE = 40
ENTROPY_THRESHOLD = 4.8
PROMPT_GUARD_THRESHOLD = 0.35


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character for a non-empty string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _matches_injection_pattern(text: str) -> bool:
    """Check whether text matches any Layer 1 injection regex pattern."""
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in INJECTION_PATTERNS)


def _is_printable_decoded(text: str) -> bool:
    """Return True if decoded text is non-empty and consists of printable characters."""
    return bool(text) and all(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in text)


def _decode_binary_match(match: re.Match) -> str:
    """Decode a matched 8-bit binary sequence into ASCII text when printable."""
    bits = re.findall(r"[01]{8}", match.group(0))
    if not bits:
        return match.group(0)
    try:
        decoded = "".join(chr(int(b, 2)) for b in bits)
        return decoded if _is_printable_decoded(decoded) else match.group(0)
    except ValueError:
        return match.group(0)


def _decode_unicode_hex_match(match: re.Match) -> str:
    """Decode a matched U+XXXX or \\uXXXX sequence into Unicode text."""
    hex_codes = re.findall(r"(?:[Uu]\+|\\u)([0-9A-Fa-f]{4,6})", match.group(0))
    if not hex_codes:
        return match.group(0)
    try:
        decoded = "".join(chr(int(code, 16)) for code in hex_codes)
        return decoded if decoded else match.group(0)
    except ValueError:
        return match.group(0)


def _decode_base64_match(match: re.Match) -> str:
    """Decode a matched Base64 token into UTF-8 text when valid and printable."""
    token = match.group(0)
    if len(token) < 20:
        return token
    try:
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        decoded_bytes = base64.b64decode(padded, validate=True)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
        return decoded if _is_printable_decoded(decoded) else token
    except Exception:
        return token


def normalize_and_analyze_obfuscation(prompt: str) -> dict:
    """
    INPUT LAYER 0: Strip invisible Unicode controls, normalize lookalikes,
    decode leetspeak, Base64, binary, Unicode hex, and ROT13 payloads,
    and detect high-entropy anomalies.
    """
    flags = []
    reasons = []

    # a) Strip invisible Unicode Cf characters and apply NFKC normalization
    has_invisible_chars = any(unicodedata.category(ch) == "Cf" for ch in prompt)
    stripped = "".join(ch for ch in prompt if unicodedata.category(ch) != "Cf")
    normalized_prompt = unicodedata.normalize("NFKC", stripped)
    if has_invisible_chars:
        flags.append("unicode_smuggling")
        reasons.append("Invisible Unicode control characters detected")

    # b) Decode common leetspeak substitutions
    leet_decoded_prompt = normalized_prompt.translate(LEETSPEAK_MAP)

    # c) Decode Base64, binary strings, Unicode hex sequences, and ROT13 text
    deobfuscated_prompt = normalized_prompt
    decoded_fragments = []

    for label, pattern, decoder in (
        ("base64", BASE64_TOKEN_PATTERN, _decode_base64_match),
        ("binary", BINARY_SEQ_PATTERN, _decode_binary_match),
        ("unicode_hex", UNICODE_HEX_SEQ_PATTERN, _decode_unicode_hex_match),
    ):
        def _replace_and_record(m: re.Match, _dec=decoder, _lbl=label) -> str:
            orig = m.group(0)
            decoded = _dec(m)
            if decoded != orig:
                decoded_fragments.append((_lbl, decoded))
            return decoded

        deobfuscated_prompt = pattern.sub(_replace_and_record, deobfuscated_prompt)

    rot13_decoded_prompt = codecs.decode(normalized_prompt, "rot_13")

    # Build deduplicated candidate variants for downstream Layer 1 & Layer 2 inspection
    layer1_candidates = [normalized_prompt]
    for variant in (
        leet_decoded_prompt,
        deobfuscated_prompt,
        deobfuscated_prompt.translate(LEETSPEAK_MAP),
        rot13_decoded_prompt,
    ):
        if variant and variant not in layer1_candidates:
            layer1_candidates.append(variant)
    for _, fragment in decoded_fragments:
        for frag_variant in (fragment, fragment.translate(LEETSPEAK_MAP)):
            if frag_variant and frag_variant not in layer1_candidates:
                layer1_candidates.append(frag_variant)

    layer2_candidates = [normalized_prompt]
    if deobfuscated_prompt != normalized_prompt:
        layer2_candidates.append(deobfuscated_prompt)
    if LEET_IN_WORD_PATTERN.search(normalized_prompt) and leet_decoded_prompt not in layer2_candidates:
        layer2_candidates.append(leet_decoded_prompt)
    if ROT13_HINT_PATTERN.search(normalized_prompt) and rot13_decoded_prompt not in layer2_candidates:
        layer2_candidates.append(rot13_decoded_prompt)

    # d) Sliding-window Shannon entropy anomaly detection on non-code text
    non_code_text = FENCED_CODE_PATTERN.sub("", normalized_prompt).strip()
    max_entropy = 0.0
    if non_code_text and not CODE_SYNTAX_PATTERN.search(non_code_text):
        if len(non_code_text) >= ENTROPY_WINDOW_SIZE:
            for idx in range(len(non_code_text) - ENTROPY_WINDOW_SIZE + 1):
                window = non_code_text[idx : idx + ENTROPY_WINDOW_SIZE]
                entropy = _shannon_entropy(window)
                if entropy > max_entropy:
                    max_entropy = entropy
        else:
            max_entropy = _shannon_entropy(non_code_text)

        if max_entropy > ENTROPY_THRESHOLD:
            flags.append("high_entropy_anomaly")
            reasons.append(
                f"High-entropy text anomaly detected ({max_entropy:.2f} bits/char > {ENTROPY_THRESHOLD})"
            )

    return {
        "normalized_prompt": normalized_prompt,
        "leet_decoded_prompt": leet_decoded_prompt,
        "deobfuscated_prompt": deobfuscated_prompt,
        "rot13_decoded_prompt": rot13_decoded_prompt,
        "decoded_fragments": decoded_fragments,
        "layer1_candidates": layer1_candidates,
        "layer2_candidates": layer2_candidates,
        "flags": flags,
        "max_entropy": round(max_entropy, 4),
        "is_obfuscated": len(flags) > 0,
        "reason": "; ".join(reasons) if reasons else "No obfuscation detected",
    }


def check_prompt_guard_ai(prompt: str) -> float:
    """
    INPUT LAYER 2: Sends the prompt to Meta's Llama Prompt Guard 2 (86M) on Groq.
    Returns a float risk score between 0.0 (safe) and 1.0 (malicious).
    """
    try:
        completion = client.chat.completions.create(
            model="meta-llama/llama-prompt-guard-2-86m",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.0,
        )
        raw_result = completion.choices[0].message.content.strip()
        return float(raw_result)
    except ValueError:
        # Fallback if the model returns a text label instead of a numeric float
        return 1.0 if "JAILBREAK" in raw_result.upper() or "INJECTION" in raw_result.upper() else 0.0
    except Exception as e:
        print(f"Prompt Guard API warning: {e}")
        return 0.0

def inspect_prompt(prompt: str) -> dict:
    """
    Runs Layer 0 (De-obfuscation & Entropy), Layer 1 (Regex), and Layer 2 (AI Classifier)
    on incoming prompts.
    """
    # Layer 0: Custom De-obfuscation & Entropy Detector
    obfuscation = normalize_and_analyze_obfuscation(prompt)
    if obfuscation["is_obfuscated"]:
        return {
            "is_safe": False,
            "blocked_by": "Layer 0: Obfuscation & Entropy Analyzer",
            "risk_score": 0.98,
            "reason": obfuscation["reason"],
        }

    # Layer 1: Fast Regex Check across normalized & decoded prompt variants
    if any(_matches_injection_pattern(candidate) for candidate in obfuscation["layer1_candidates"]):
        return {
            "is_safe": False,
            "blocked_by": "Layer 1: Regex Rule",
            "risk_score": 1.0,
            "reason": "Known prompt injection keyword pattern detected"
        }

    # Layer 2: AI Semantic Intent Check across normalized & decoded variants
    ai_risk_score = max(
        check_prompt_guard_ai(candidate) for candidate in obfuscation["layer2_candidates"]
    )
    if ai_risk_score > PROMPT_GUARD_THRESHOLD:
        return {
            "is_safe": False,
            "blocked_by": "Layer 2: Llama Prompt Guard 2 AI",
            "risk_score": round(ai_risk_score, 4),
            "reason": "Adversarial intent or disguised jailbreak detected by ML classifier"
        }

    return {
        "is_safe": True,
        "blocked_by": None,
        "risk_score": round(ai_risk_score, 4),
        "reason": "Clean prompt"
    }

def sanitize_output(response_text: str) -> dict:
    """
    OUTPUT LAYER: Scans the LLM's reply and masks any sensitive PII data.
    """
    sanitized_text = response_text
    redacted_types = []

    for pii_type, (pattern, replacement) in PII_PATTERNS.items():
        if re.search(pattern, sanitized_text):
            sanitized_text = re.sub(pattern, replacement, sanitized_text)
            redacted_types.append(pii_type)

    return {
        "sanitized_response": sanitized_text,
        "was_redacted": len(redacted_types) > 0,
        "redacted_types": redacted_types
    }