
import re
import ipaddress
from urllib.parse import urlsplit
import tldextract

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "banking", "password", "billing", "webscr",
    "suspend", "authenticate", "wallet", "recover", "unlock"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rebrand.ly", "shorte.st"
}

_TLD_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=None
)


def extract_url_features(value, remove_www=False):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("URL must be a non-empty string")

    raw_url = value.strip()

    # Capture HTTPS from the original URL
    is_https = int(
        raw_url.lower().startswith("https://")
    )

    # Remove the scheme for lexical analysis
    url = re.sub(
        r"^https?://",
        "",
        raw_url,
        flags=re.IGNORECASE
    )

    if url.startswith("//"):
        url = url[2:]

    # Controlled normalization experiment
    if remove_www:
        url = re.sub(
            r"^www\.",
            "",
            url,
            count=1,
            flags=re.IGNORECASE
        )

    # Parse the URL
    try:
        parsed = urlsplit("//" + url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except ValueError as e:
        raise ValueError("Invalid URL hostname") from e

    if not hostname:
        raise ValueError("URL has no hostname")

    ext = _TLD_EXTRACTOR(hostname)

    tld = ext.suffix
    subdomain = ext.subdomain

    url_length = len(url)
    domain_length = len(hostname)

    try:
        ipaddress.ip_address(hostname)
        is_domain_ip = 1
    except ValueError:
        is_domain_ip = 0

    tld_length = len(tld)

    no_of_subdomain = (
        len(subdomain.split("."))
        if subdomain else 0
    )

    no_of_dots = url.count(".")

    no_of_letters = sum(
        c.isalpha() for c in url
    )

    letter_ratio = (
        no_of_letters / url_length
        if url_length else 0
    )

    no_of_digits = sum(
        c.isdigit() for c in url
    )

    digit_ratio = (
        no_of_digits / url_length
        if url_length else 0
    )

    no_of_equals = url.count("=")
    no_of_qmark = url.count("?")
    no_of_ampersand = url.count("&")
    no_of_dash = url.count("-")
    no_of_underscore = url.count("_")

    other_special = sum(
        1 for c in url
        if not c.isalnum() and c not in ".-_/:" 
    )

    special_count = sum(
        1 for c in url
        if not c.isalnum()
    )

    special_ratio = (
        special_count / url_length
        if url_length else 0
    )

    encoded_matches = re.findall(
        r"%[0-9a-fA-F]{2}",
        url
    )

    has_obfuscation = int(
        bool(encoded_matches)
    )

    no_of_obfuscated_char = len(
        encoded_matches
    )

    obfuscation_ratio = (
        no_of_obfuscated_char / url_length
        if url_length else 0
    )

    longest_run = 0
    current_run = 0
    previous = None

    for ch in url:
        if ch == previous:
            current_run += 1
        else:
            current_run = 1

        longest_run = max(
            longest_run,
            current_run
        )
        previous = ch

    char_continuation_rate = (
        longest_run / url_length
        if url_length else 0
    )

    has_at_symbol = int("@" in url)

    url_lower = url.lower()

    suspicious_count = sum(
        word in url_lower
        for word in SUSPICIOUS_WORDS
    )

    has_suspicious_words = int(
        suspicious_count > 0
    )

    is_shortened = int(
        hostname in SHORTENERS
    )

    path = parsed.path
    path_length = len(path)

    no_of_path_segments = len([
        segment
        for segment in path.split("/")
        if segment
    ])

    try:
        has_port = int(
            parsed.port is not None
        )
    except ValueError:
        has_port = 0

    return {
        "URLLength": url_length,
        "DomainLength": domain_length,
        "IsDomainIP": is_domain_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": no_of_subdomain,
        "NoOfDots": no_of_dots,
        "IsHTTPS": is_https,
        "NoOfLettersInURL": no_of_letters,
        "LetterRatioInURL": letter_ratio,
        "NoOfDegitsInURL": no_of_digits,
        "DegitRatioInURL": digit_ratio,
        "NoOfEqualsInURL": no_of_equals,
        "NoOfQMarkInURL": no_of_qmark,
        "NoOfAmpersandInURL": no_of_ampersand,
        "NoOfDashInURL": no_of_dash,
        "NoOfUnderscoreInURL": no_of_underscore,
        "NoOfOtherSpecialCharsInURL": other_special,
        "SpacialCharRatioInURL": special_ratio,
        "HasObfuscation": has_obfuscation,
        "NoOfObfuscatedChar": no_of_obfuscated_char,
        "ObfuscationRatio": obfuscation_ratio,
        "CharContinuationRate": char_continuation_rate,
        "HasAtSymbol": has_at_symbol,
        "HasSuspiciousWords": has_suspicious_words,
        "NoOfSuspiciousWords": suspicious_count,
        "IsShortenedURL": is_shortened,
        "PathLength": path_length,
        "NoOfPathSegments": no_of_path_segments,
        "HasPort": has_port
    }
