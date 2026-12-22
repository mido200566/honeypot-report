"""Hide IP addresses and usernames, and make attacker text safe to put in Markdown."""
import hashlib
import hmac
import re
import secrets

COMMON_USERS = {"root", "admin", "user", "test", "ubuntu", "guest", "oracle", "pi", "support"}
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
HEX_COLON_DOT = re.compile(r"[0-9A-Fa-f:.]+")


class Anonymiser:
    def __init__(self):
        # A new random key for every report, never saved. Without it the
        # hashes cannot be reversed by trying every IPv4 address.
        self.key = secrets.token_bytes(32)

    def _short_hash(self, value):
        return hmac.new(self.key, str(value).encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:8]

    def ip(self, value):
        return "ip-" + self._short_hash(value)

    def user(self, name):
        if name in COMMON_USERS:
            return name
        return "user-" + self._short_hash(name)

    def _replace_ipv6(self, match):
        text = match.group()
        # "::" or 4+ colons looks like IPv6. A time such as 12:34:56 does not.
        looks_like_ipv6 = "::" in text or text.count(":") >= 4
        if looks_like_ipv6 and any(c not in ":." for c in text):
            return self.ip(text)
        return text

    def clean(self, text):
        """Return attacker text with no IPs, no live URLs and no Markdown break-out."""
        text = "".join(c if c.isprintable() else " " for c in str(text))
        text = HEX_COLON_DOT.sub(self._replace_ipv6, text)
        text = IPV4.sub(lambda m: self.ip(m.group()), text)
        text = re.sub("(?i)http", "hxxp", text)
        text = re.sub("(?i)ftp://", "fxp://", text)
        text = re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)  # example.com -> example[.]com
        text = text.replace("`", "'")  # the report wraps this text in backticks
        if len(text) > 200:
            text = text[:200] + "..."
        return text
