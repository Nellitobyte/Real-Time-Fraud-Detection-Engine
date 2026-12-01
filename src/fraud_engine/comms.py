"""Motore Threat-Intelligence multicanale (Mail, SMS, Audio) strettamente causale."""

from __future__ import annotations

import email
import email.policy
import email.utils
import html
import json
import os
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .schemas import UserProfile, normalize_timestamp

_URL_RE = re.compile(
    r"(?:https?://[^\s\"'<>]+|\b(?:bit\.ly|tinyurl\.com|t\.co|is\.gd)/[^\s\"'<>]+)",
    re.IGNORECASE,
)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_SPACED_IBAN_RE = re.compile(
    r"\b([A-Z]{2}\d{2}(?:[\s-][A-Z0-9]{2,4}){2,7}(?:[\s-][A-Z0-9]{1,4})?)\b"
)
_IBAN_TRAILING_PROSE_WORDS = frozenset(
    {
        "EUR",
        "USD",
        "GBP",
        "CHF",
        "NOW",
        "ASAP",
        "SOON",
        "FAST",
        "HERE",
        "OK",
        "YES",
        "NO",
        "ORA",
        "QUI",
        "PER",
        "CON",
        "SU",
        "DA",
        "IN",
        "AL",
        "TO",
        "AT",
        "BY",
        "ON",
        "OR",
        "AND",
        "THE",
        "FOR",
        "BANK",
        "SAFE",
        "CALL",
        "ONLY",
        "HELP",
        "SEND",
        "WIRE",
        "HOLD",
        "STOP",
        "CODE",
        "INFO",
        "TEXT",
        "FROM",
        "INTO",
        "WITH",
        "YOUR",
        "THEN",
        "NEXT",
        "OGGI",
        "SOLO",
    }
)
_AMOUNT_NUM_SUBPATTERN = (
    r"(?<![\d.,])"
    r"(?:\d{1,3}(?:,\d{3})+(?:\.\d{2})?|\d{1,3}(?:\.\d{3})+(?:,\d{2})?|\d{1,6}[.,]\d{2}|\d{2,6})"
    r"(?!(?:\d|[.,]\d))"
)
_CURRENCY_TOKEN_SUBPATTERN = (
    r"(?:(?<![A-Za-z])(?:EUR|USD|GBP|euros?|dollars?|pounds?)(?![A-Za-z])|€|\$|£)"
)
_AMOUNT_RE = re.compile(
    rf"(?:{_CURRENCY_TOKEN_SUBPATTERN}\s*({_AMOUNT_NUM_SUBPATTERN})"
    rf"|({_AMOUNT_NUM_SUBPATTERN})\s*{_CURRENCY_TOKEN_SUBPATTERN})",
    re.IGNORECASE,
)
_TRANSCRIPT_PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}")
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|info|biz|eu|de|fr|it|uk)\b",
    re.IGNORECASE,
)
_AUDIO_FILENAME_RE = re.compile(
    r"^(?P<ymd>\d{8})_(?P<hms>\d{6})-(?P<name>.+)\.(?:mp3|wav|m4a|ogg|flac)$",
    re.IGNORECASE,
)
_PHONE_CLEAN_RE = re.compile(r"[^\d+]")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_STYLE_SCRIPT_RE = re.compile(r"<(style|script)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)

# Pattern generalizzabili di phishing/smishing/typosquatting su URL (zero hardcoding di brand specifici)
_HOMOGLYPH_LABEL_RE = re.compile(r"(?=[a-z0-9]{5,})[a-z]+[01345][a-z]+")
_HYPHEN_ACTION_HOST_RE = re.compile(
    r"(?:-(?:verify|secure|customs|renewal|alerts?|claim|login|restore|pay|update)\b"
    r"|\b(?:verify|secure|claims?|billing-update|secure-claim|secure-payments)-(?!advisory\b)"
    r"|\b[a-z0-9-]+(?:verify|secure|customs|release|claim|update|vfy)-?\d{4}\b)",
    re.IGNORECASE,
)
_TYPO_DOUBLE_CONSONANT_RE = re.compile(r"[bcdfghjklmnpqrstvwxz]([bcdfghjkpqvwxz])\1(?=$|[-.])")
_TRIPLE_CHAR_RE = re.compile(r"([a-z])\1\1")
_SHORTENER_HOSTS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd"})
_SHORTLINK_RISK_SLUG_RE = re.compile(
    r"(?:verify|claim|restore|secure|unlock|customs|rel\b|payp|[a-z]{2,}[01345][a-z]{2,})",
    re.IGNORECASE,
)

# Lessico generalizzabile di urgenza, coercizione e social engineering
_COERCION_PATTERNS: tuple[tuple[re.Pattern[str], float], ...] = (
    (re.compile(r"\bverify\s+(?:immediately|now|identity|your\s+(?:account|bank|id))\b", re.I), 0.25),
    (re.compile(r"\bavoid\s+(?:account\s+)?(?:suspension|lock|freeze|forfeiture|return|cancellation)\b", re.I), 0.28),
    (re.compile(r"\b(?:prevent|avoid)\s+(?:immediate\s+)?(?:suspension|account\s+lock|freeze)\b", re.I), 0.28),
    (re.compile(r"\baccount\s+(?:has\s+been\s+|is\s+|will\s+be\s+)?(?:locked|suspended|frozen|restricted)\b", re.I), 0.28),
    (re.compile(r"\b(?:unusual|suspicious|irregular|unauthorized)\s+(?:sign-in|login|activity|access|crypto|withdrawal|trading)\b", re.I), 0.24),
    (re.compile(r"\b(?:restore|unlock)\s+(?:your\s+)?access\b", re.I), 0.22),
    (re.compile(r"\b(?:overdue|unpaid)\s+(?:supplier|invoice|delivery\s+fee|customs|fee)\b", re.I), 0.26),
    (re.compile(r"\bupdated\s+(?:banking|payment\s+details|bank\s+details)\b", re.I), 0.32),
    (re.compile(r"\b(?:claim\s+your\s+(?:prize|crypto\s+profit)|lottery\s+winner|unclaimed\s+crypto\s+profit)\b", re.I), 0.30),
    (re.compile(r"\bparcel\s+is\s+held\s+by\s+customs\b", re.I), 0.30),
)

# Filtro anti-falsi-positivi per avvisi educativi / simulazioni anti-phishing
_AWARENESS_BENIGN_RE = re.compile(
    r"(?:\bdo\s+not\s+click\s+any\s+links\b"
    r"|\bphishing\s+sim\b"
    r"|\btraining\s+alert\b"
    r"|\bspot\s+fake\s+verify\b"
    r"|\bcan['’]t\s+help\s+create\s+phishing\b)",
    re.IGNORECASE,
)

# Classificatore semantico vishing (safe-account, sextortion, authority coercion, credential theft)
_VISHING_SAFE_ACCOUNT_RE = re.compile(
    r"(?:\bsafe\s+account\b|\bsecure\s+account\b|\bprotected\s+account\b"
    r"|\bholding\s+account\b|\bbridge\s+account\b|\bconto\s+sicuro\b"
    r"|\bconto\s+protetto\b|\bconto\s+di\s+sicurezza\b|\bsicheres\s+konto\b"
    r"|\bcompte\s+s[eé]curis[eé]\b)",
    re.IGNORECASE,
)
_VISHING_BANK_IMPERSONATION_RE = re.compile(
    r"(?:\bfraud\s+department\b|\bbank\s+security\b|\bsecurity\s+department\b"
    r"|\bsecurity\s+team\b|\banti-?fraud\b|\bufficio\s+antifrode\b"
    r"|\bufficio\s+frodi\b|\bsicurezza\s+bancaria\b|\bcard\s+security\b)",
    re.IGNORECASE,
)
_VISHING_TRANSFER_ACTION_RE = re.compile(
    r"(?:\btransfer\b|\bmove\s+(?:your\s+)?(?:funds|money)\b|\bprotect\s+your\s+funds\b"
    r"|\bwire\b|\bsposta\b|\bspostar(?:e|l[oaie])\b|\btrasferisci\b|\btrasferir(?:e|l[oaie])\b"
    r"|\bbonifico\b|\bbonificar(?:e|l[oaie])\b|\binviar(?:e|l[oaie])\b|\bversar(?:e|l[oaie])\b"
    r"|\bmetter(?:e|l[oaie]|ti|vi|ci)\s+al\s+sicuro\b|\bprotegger(?:e|l[oaie]|ti|vi|ci)\b"
    r"|\bcompromised\b|\bunauthorized\b|\bfreeze\b|\bverify\b|\botp\b|\bpin\b"
    r"|\bsecurity\s+code\b|\banydesk\b|\bteamviewer\b|\biban\b)",
    re.IGNORECASE,
)
_VISHING_SEXTORTION_CLAIM_RE = re.compile(
    r"(?:\bwebcam\b|\bprivate\s+video\b|\bintimate\b|\badult\s+site\b"
    r"|\brecorded\s+you\b|\bcompromised\s+your\s+(?:device|camera|computer)\b"
    r"|\bhacked\s+your\s+(?:device|camera|webcam)\b|\bfoto\s+private\b"
    r"|\bvideo\s+compromettenti\b|\bimmagini\s+intime\b)",
    re.IGNORECASE,
)
_VISHING_EXTORTION_DEMAND_RE = re.compile(
    r"(?:\bshare\s+with\s+(?:your\s+)?contacts\b|\bsend\s+to\s+(?:your\s+)?contacts\b"
    r"|\bpublish\b|\bexpose\b|\bleak\b|\bbitcoin\b|\bbtc\b|\bcrypto\s+wallet\b"
    r"|\bransom\b|\bblackmail\b|\bricatto\b|\bpay\b|\bwithin\s+\d+\s+hours?\b"
    r"|\bentro\s+\d+\s+or[ea]\b|\btrasferisci\b)",
    re.IGNORECASE,
)
_VISHING_AUTHORITY_RE = re.compile(
    r"(?:\bpolice\b|\bcarabinieri\b|\bguardia\s+di\s+finanza\b|\binterpol\b"
    r"|\beuropol\b|\bfbi\b|\btax\s+authority\b|\birs\b|\bhmrc\b"
    r"|\bagenzia\s+delle\s+entrate\b|\bfinanzamt\b|\barrest\s+warrant\b"
    r"|\bmandato\s+di\s+cattura\b|\blawsuit\b|\blegal\s+action\b|\bcustoms\s+fee\b"
    r"|\bcustoms\s+duty\b|\bsdoganamento\b|\bpenalty\b|\bfine\b|\bsanzione\b|\btribunale\b)",
    re.IGNORECASE,
)
_VISHING_COERCIVE_PRESSURE_RE = re.compile(
    r"(?:\bpay\s+now\b|\bpay\s+immediately\b|\bwire\b|\btransfer\b|\bgift\s+card\b"
    r"|\bvoucher\b|\bbitcoin\b|\bcrypto\b|\bdo\s+not\s+hang\s+up\b"
    r"|\bnon\s+riattaccare\b|\bkeep\s+this\s+confidential\b|\bdo\s+not\s+tell\s+anyone\b"
    r"|\bnon\s+dirlo\s+a\s+nessuno\b|\bimmediately\b|\bsubito\b|\burgente\b|\biban\b"
    r"|\barrest\b|\bfrozen\b)",
    re.IGNORECASE,
)
_VISHING_CREDENTIAL_SECRET_RE = re.compile(
    r"(?:\bone-time\s+password\b|\botp\b|\bverification\s+code\b|\bsecurity\s+code\b"
    r"|\bcodice\s+di\s+verifica\b|\bcodice\s+dispositivo\b|\bpin\b|\bcvv\b"
    r"|\bpasscode\b|\banydesk\b|\bteamviewer\b|\bremote\s+access\b|\bcontrollo\s+remoto\b)",
    re.IGNORECASE,
)
_VISHING_CREDENTIAL_ELICIT_RE = re.compile(
    r"(?:\bread\s+back\b|\bread\s+out\b|\btell\s+me\b|\bprovide\b|\bshare\b"
    r"|\bgive\s+me\b|\bconfirm\b|\benter\b|\binstall\b|\bdownload\b|\bdimmi\b"
    r"|\bcomunicami\b|\bfornisci\b|\binstalla\b|\bscarica\b"
    r"|\baccount\s+(?:has\s+been\s+|is\s+)?(?:locked|suspended|compromised|bloccato)\b)",
    re.IGNORECASE,
)
_VISHING_SECRECY_URGENCY_RE = re.compile(
    r"(?:\bdo\s+not\s+hang\s+up\b|\bnon\s+riattaccare\b|\bkeep\s+this\s+confidential\b"
    r"|\bdo\s+not\s+tell\s+anyone\b|\bnon\s+dirlo\s+a\s+nessuno\b|\bimmediately\b|\bsubito\b)",
    re.IGNORECASE,
)

_LIGATURE_MAP = str.maketrans(
    {
        "ß": "ss",
        "ẞ": "ss",
        "ø": "o",
        "Ø": "o",
        "æ": "ae",
        "Æ": "ae",
        "œ": "oe",
        "Œ": "oe",
        "đ": "d",
        "Đ": "d",
        "ł": "l",
        "Ł": "l",
    }
)


def _repair_mojibake(text: str) -> str:
    """Ripara eventuali sequenze UTF-8 NFD/NFC decodificate erroneamente in CP850/CP437/Latin-1."""
    if not text or text.isascii():
        return text
    if any(ord(ch) > 0x00FF for ch in text):
        for enc in ("cp850", "cp437"):
            try:
                return text.encode(enc).decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
    if "\xc3" in text or "\xcc" in text:
        for enc in ("latin1", "cp1252"):
            try:
                return text.encode(enc).decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
    return text


def _ascii_fold(text: str) -> str:
    """Normalizza Unicode (NFD/NFC + mojibake) in ASCII minuscolo ripulito."""
    if not text:
        return ""
    repaired = _repair_mojibake(text).translate(_LIGATURE_MAP)
    decomposed = unicodedata.normalize("NFKD", repaired)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return re.sub(r"\s+", " ", stripped).strip().lower()


def _alpha_tokens(text: str) -> list[str]:
    """Estrae token alfabetici ASCII dal testo normalizzato."""
    return re.findall(r"[a-z]+", _ascii_fold(text))


@dataclass(slots=True)
class CommsExposure:
    has_recent_lure: bool = False
    lure_score: float = 0.0
    direct_entity_match: bool = False
    channels: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass(slots=True)
class _ThreatEvent:
    timestamp: datetime
    channel: str
    score: float
    ibans: frozenset[str] = field(default_factory=frozenset)
    amounts: tuple[float, ...] = ()
    summary: str = ""


@dataclass(slots=True)
class _IndexedUser:
    canonical_key: str
    first_fold: str
    last_fold: str
    full_fold: str
    city_fold: str
    first_re: re.Pattern[str] | None
    last_re: re.Pattern[str] | None
    city_re: re.Pattern[str] | None


class CommsThreatIntelEngine:
    """Motore di correlazione causale per phishing (mail), smishing (SMS) e vishing (audio)."""

    def __init__(
        self,
        window_hours: float = 72.0,
        enable_stt: bool | None = None,
    ) -> None:
        self.window_hours = max(1.0, float(window_hours))
        if enable_stt is None:
            env_val = os.getenv("FRAUD_ENABLE_AUDIO_STT", "").strip().lower()
            self.enable_stt = env_val in {"1", "true", "yes", "on"}
        else:
            self.enable_stt = bool(enable_stt)
        self._whisper_model: Any = None
        self._events_by_user: dict[str, list[_ThreatEvent]] = defaultdict(list)
        self._timestamps_by_user: dict[str, list[datetime]] = {}
        self._alias_to_canonical: dict[str, str] = {}

    def load_from_dir(
        self,
        data_dir: Path,
        users: Iterable[UserProfile],
        biotag_to_key: dict[str, str],
    ) -> int:
        """Carica e indicizza segnali di minaccia da mails.json, sms.json e audio/."""
        self._events_by_user.clear()
        self._timestamps_by_user.clear()
        self._alias_to_canonical.clear()

        base_dir = Path(data_dir)
        mails_path = base_dir / "mails.json"
        sms_path = base_dir / "sms.json"
        audio_dir = base_dir / "audio"

        has_mails = mails_path.is_file()
        has_sms = sms_path.is_file()
        has_audio = audio_dir.is_dir()
        if not (has_mails or has_sms or has_audio):
            return 0

        indexed_users = self._index_users(users, biotag_to_key)
        if not indexed_users:
            return 0

        loaded = 0
        if has_mails:
            loaded += self._load_mails(mails_path, indexed_users)
        if has_sms:
            loaded += self._load_sms(sms_path, indexed_users)
        if has_audio:
            loaded += self._load_audio(audio_dir, indexed_users)

        for user_key, ev_list in self._events_by_user.items():
            ev_list.sort(key=lambda ev: ev.timestamp)
            self._timestamps_by_user[user_key] = [ev.timestamp for ev in ev_list]

        return loaded

    def evaluate_exposure(
        self,
        user_key: str,
        timestamp: datetime,
        recipient_iban: str = "",
        amount: float = 0.0,
    ) -> CommsExposure:
        """Valuta l'esposizione causale a esche nell'intervallo [timestamp - window_hours, timestamp]."""
        canonical = self._resolve_user_key(user_key)
        if not canonical:
            return CommsExposure()

        events = self._events_by_user.get(canonical)
        ts_list = self._timestamps_by_user.get(canonical)
        if not events or not ts_list:
            return CommsExposure()

        tx_ts = (
            timestamp
            if isinstance(timestamp, datetime) and timestamp.tzinfo is None
            else normalize_timestamp(timestamp)
        )
        window_start = tx_ts - timedelta(hours=self.window_hours)

        lo = bisect_left(ts_list, window_start)
        hi = bisect_right(ts_list, tx_ts)
        recent_events = events[lo:hi]
        if not recent_events:
            return CommsExposure()

        clean_iban = recipient_iban.strip().upper().replace(" ", "") if recipient_iban else ""
        direct_match = False

        # Controlla match diretto su IBAN o importo esca strettamente nella finestra attiva
        if len(clean_iban) >= 15:
            for ev in reversed(recent_events):
                if clean_iban in ev.ibans:
                    direct_match = True
                    break

        if not direct_match and amount >= 50.0:
            for ev in reversed(recent_events):
                if any(abs(amount - lure_amt) <= 0.01 for lure_amt in ev.amounts):
                    direct_match = True
                    break

        active_events = recent_events

        channels: list[str] = []
        for ev in active_events:
            if ev.channel not in channels:
                channels.append(ev.channel)

        best_ev = max(active_events, key=lambda ev: (ev.score, ev.timestamp))
        base_score = best_ev.score
        multi_bonus = 0.05 if len(active_events) >= 2 else 0.0
        delta_hours = max(0.0, (tx_ts - best_ev.timestamp).total_seconds() / 3600.0)
        recency_bonus = 0.04 if delta_hours <= 12.0 else 0.0

        final_score = min(1.0, base_score + multi_bonus + recency_bonus)
        if direct_match:
            final_score = max(final_score, 0.95)
        final_score = round(final_score, 3)

        ch_label = "+".join(channels)
        if direct_match:
            reason = (
                f"Corrispondenza diretta entità con esca Phishing/BEC "
                f"({ch_label}, -{delta_hours:.1f}h)"
            )
        elif "mail" in channels or "sms" in channels:
            reason = (
                f"Preceduto da tentativo di Smishing/Phishing "
                f"({ch_label}, -{delta_hours:.1f}h)"
            )
        else:
            if best_ev.summary:
                reason = (
                    f"Vishing rilevato da trascrizione audio [{best_ev.summary}] "
                    f"({ch_label}, -{delta_hours:.1f}h)"
                )
            else:
                reason = (
                    f"Preceduto da contatto vocale sospetto / possibile Vishing "
                    f"({ch_label}, -{delta_hours:.1f}h)"
                )

        return CommsExposure(
            has_recent_lure=True,
            lure_score=final_score,
            direct_entity_match=direct_match,
            channels=channels,
            reason=reason,
        )

    # ------------------------------------------------------------------
    # Indicizzazione dinamica utenti (zero nomi/telefoni/IBAN cablati)
    # ------------------------------------------------------------------

    def _index_users(
        self,
        users: Iterable[UserProfile],
        biotag_to_key: dict[str, str],
    ) -> list[_IndexedUser]:
        indexed: list[_IndexedUser] = []
        seen_canonical: set[str] = set()

        for user in users:
            canonical = user.iban or user.user_id or user.full_name
            if user.biotag and user.biotag in biotag_to_key:
                canonical = biotag_to_key[user.biotag]
            if not canonical:
                continue

            first_fold = _ascii_fold(user.first_name)
            last_fold = _ascii_fold(user.last_name)
            full_fold = _ascii_fold(user.full_name)
            city_fold = _ascii_fold(user.residence.city) if user.residence else ""

            aliases = {
                canonical,
                user.iban,
                user.user_id,
                user.biotag,
                user.full_name,
                user.full_name.lower(),
                full_fold,
                full_fold.replace(" ", "").replace("-", ""),
            }
            for alias in aliases:
                if alias:
                    self._alias_to_canonical[alias] = canonical
                    self._alias_to_canonical[unicodedata.normalize("NFC", alias)] = canonical

            if canonical in seen_canonical:
                continue
            seen_canonical.add(canonical)

            first_re = (
                re.compile(rf"\b{re.escape(first_fold)}\b")
                if len(first_fold) >= 2
                else None
            )
            last_re = (
                re.compile(rf"\b{re.escape(last_fold)}\b")
                if len(last_fold) >= 2
                else None
            )
            city_re = (
                re.compile(rf"\b{re.escape(city_fold)}\b")
                if len(city_fold) >= 3
                else None
            )

            indexed.append(
                _IndexedUser(
                    canonical_key=canonical,
                    first_fold=first_fold,
                    last_fold=last_fold,
                    full_fold=full_fold,
                    city_fold=city_fold,
                    first_re=first_re,
                    last_re=last_re,
                    city_re=city_re,
                )
            )

        for biotag, target_key in biotag_to_key.items():
            if not biotag or not target_key:
                continue
            resolved = self._alias_to_canonical.get(target_key, target_key)
            self._alias_to_canonical[biotag] = resolved
            self._alias_to_canonical[unicodedata.normalize("NFC", biotag)] = resolved
            self._alias_to_canonical[target_key] = resolved

        return indexed

    def _resolve_user_key(self, raw_key: str) -> str:
        if not raw_key:
            return ""
        if raw_key in self._alias_to_canonical:
            return self._alias_to_canonical[raw_key]
        nfc = unicodedata.normalize("NFC", raw_key)
        if nfc in self._alias_to_canonical:
            return self._alias_to_canonical[nfc]
        folded = _ascii_fold(raw_key)
        if folded in self._alias_to_canonical:
            return self._alias_to_canonical[folded]
        compact = folded.replace(" ", "").replace("-", "")
        return self._alias_to_canonical.get(compact, "")

    def _match_user_by_name(
        self,
        raw_name_or_addr: str,
        indexed_users: list[_IndexedUser],
    ) -> str:
        tokens = _alpha_tokens(raw_name_or_addr)
        if not tokens:
            return ""
        joined = " ".join(tokens)

        # 1. Match esatto nome + cognome
        for u in indexed_users:
            if u.full_fold and u.full_fold in joined:
                return u.canonical_key
            if u.first_fold in tokens and u.last_fold in tokens:
                return u.canonical_key

        # 2. Match fuzzy su prefissi/sottosequenze (gestisce eventuali troncamenti di accenti)
        best_key = ""
        best_score = 0
        for u in indexed_users:
            u_first = re.sub(r"[^a-z]", "", u.first_fold)
            u_last = re.sub(r"[^a-z]", "", u.last_fold)
            if not u_first or not u_last:
                continue
            score = 0
            for tok in tokens:
                if tok == u_first:
                    score += 4
                elif len(tok) >= 3 and (u_first.startswith(tok[:3]) and tok[-1] == u_first[-1]):
                    score += 2
                if tok == u_last:
                    score += 5
                elif len(tok) >= 3 and (u_last.startswith(tok[:2]) and tok[-2:] == u_last[-2:]):
                    score += 3
            if score > best_score and score >= 5:
                best_score = score
                best_key = u.canonical_key

        return best_key

    # ------------------------------------------------------------------
    # Ingestione Mail (RFC-5322), SMS (auto-inferenza telefono) e Audio
    # ------------------------------------------------------------------

    def _load_mails(self, mails_path: Path, indexed_users: list[_IndexedUser]) -> int:
        with open(mails_path, encoding="utf-8") as fh:
            raw_data = json.loads(fh.read().lstrip("\ufeff"))

        if isinstance(raw_data, dict):
            raw_items = raw_data.get("mails", [])
        elif isinstance(raw_data, list):
            raw_items = raw_data
        else:
            return 0

        count = 0
        for item in raw_items:
            raw_mail = item.get("mail", "") if isinstance(item, dict) else str(item)
            if not raw_mail:
                continue

            msg = email.message_from_string(raw_mail, policy=email.policy.default)
            to_header = str(msg.get("To", ""))
            from_header = str(msg.get("From", ""))
            subj_header = str(msg.get("Subject", ""))
            date_header = str(msg.get("Date", ""))

            ts = self._parse_rfc5322_date(date_header)
            if ts is None:
                continue

            user_key = ""
            for disp_name, addr in email.utils.getaddresses([to_header]):
                local_part = addr.split("@", 1)[0].replace(".", " ").replace("_", " ")
                user_key = self._match_user_by_name(f"{disp_name} {local_part}", indexed_users)
                if user_key:
                    break
            if not user_key:
                user_key = self._match_user_by_name(to_header, indexed_users)
            if not user_key:
                continue

            body_raw = self._extract_email_body(msg) or raw_mail
            visible_body = html.unescape(
                _HTML_TAG_RE.sub(" ", _STYLE_SCRIPT_RE.sub(" ", body_raw))
            )
            full_text_for_urls = f"{from_header}\n{subj_header}\n{html.unescape(body_raw)}"
            visible_text = f"{from_header}\n{subj_header}\n{visible_body}"

            score, ibans, amounts = self._score_text_lure(
                sender=from_header,
                subject=subj_header,
                visible_text=visible_text,
                url_source_text=full_text_for_urls,
            )
            if score >= 0.45:
                self._events_by_user[user_key].append(
                    _ThreatEvent(
                        timestamp=ts,
                        channel="mail",
                        score=score,
                        ibans=ibans,
                        amounts=amounts,
                    )
                )
                count += 1

        return count

    def _load_sms(self, sms_path: Path, indexed_users: list[_IndexedUser]) -> int:
        with open(sms_path, encoding="utf-8") as fh:
            raw_data = json.loads(fh.read().lstrip("\ufeff"))

        if isinstance(raw_data, dict):
            raw_items = raw_data.get("sms", [])
        elif isinstance(raw_data, list):
            raw_items = raw_data
        else:
            return 0

        parsed_blocks: list[tuple[bool, str, str, datetime, str]] = []
        votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

        for item in raw_items:
            raw_sms = item.get("sms", "") if isinstance(item, dict) else str(item)
            if not raw_sms:
                continue
            is_conv = "=== SMS CONVERSATION ===" in raw_sms
            blocks = self._split_sms_blocks(raw_sms)

            for frm, to, dt, msg_body in blocks:
                parsed_blocks.append((is_conv, frm, to, dt, msg_body))
                phone = self._extract_phone(to) or self._extract_phone(frm)
                if not phone:
                    continue
                folded_ctx = _ascii_fold(f"{frm} {to} {msg_body}")
                for u in indexed_users:
                    pts = 0
                    has_first = bool(u.first_re and u.first_re.search(folded_ctx))
                    has_last = bool(u.last_re and u.last_re.search(folded_ctx))
                    has_city = bool(u.city_re and u.city_re.search(folded_ctx))
                    if has_first:
                        pts += 3
                    if has_last:
                        pts += 3
                    if has_city:
                        pts += 2
                    if has_first and has_city:
                        pts += 3
                    if pts > 0:
                        votes[phone][u.canonical_key] += pts

        phone_to_user = self._assign_phones_to_users(votes)

        count = 0
        for is_conv, frm, to, dt, msg_body in parsed_blocks:
            combined_text = f"{frm}\n{msg_body}"
            if is_conv:
                conv_url_score, _ = self._score_urls(combined_text)
                if conv_url_score < 0.70 or not any(
                    pat.search(combined_text) for pat, _ in _COERCION_PATTERNS
                ):
                    continue

            phone = self._extract_phone(to) or self._extract_phone(frm)
            user_key = phone_to_user.get(phone, "") if phone else ""
            if not user_key:
                user_key = self._fallback_sms_user_match(combined_text, indexed_users)
            if not user_key:
                continue

            score, ibans, amounts = self._score_text_lure(
                sender=frm,
                subject="",
                visible_text=combined_text,
                url_source_text=combined_text,
            )
            if score >= 0.45:
                self._events_by_user[user_key].append(
                    _ThreatEvent(
                        timestamp=dt,
                        channel="sms",
                        score=score,
                        ibans=ibans,
                        amounts=amounts,
                    )
                )
                count += 1

        return count

    @staticmethod
    def _audio_key_variants(name: str) -> list[str]:
        if not name:
            return []
        repaired = _repair_mojibake(name)
        folded = _ascii_fold(name)
        candidates = [
            name,
            unicodedata.normalize("NFC", name),
            unicodedata.normalize("NFD", name),
            repaired,
            unicodedata.normalize("NFC", repaired),
            unicodedata.normalize("NFD", repaired),
            folded,
        ]
        ordered: list[str] = []
        seen: set[str] = set()
        for item in candidates:
            for form in (item, item.lower()):
                if form and form not in seen:
                    seen.add(form)
                    ordered.append(form)
        return ordered

    @staticmethod
    def _load_transcript_json(path: Path) -> dict[str, str]:
        if not path.is_file():
            return {}
        try:
            with open(path, encoding="utf-8") as fh:
                raw_data = json.loads(fh.read().lstrip("\ufeff"))
        except (OSError, json.JSONDecodeError, ValueError):
            return {}

        if isinstance(raw_data, dict) and "transcripts" in raw_data and len(raw_data) == 1:
            raw_data = raw_data["transcripts"]

        parsed: dict[str, str] = {}
        if isinstance(raw_data, dict):
            for key, val in raw_data.items():
                if not isinstance(key, str):
                    continue
                if isinstance(val, str):
                    txt = val.strip()
                elif isinstance(val, dict):
                    raw_txt = val.get("transcript") or val.get("text") or ""
                    txt = str(raw_txt).strip()
                else:
                    txt = ""
                if txt:
                    parsed[key] = txt
        elif isinstance(raw_data, list):
            for item in raw_data:
                if not isinstance(item, dict):
                    continue
                key = str(
                    item.get("file")
                    or item.get("filename")
                    or item.get("audio")
                    or item.get("name")
                    or ""
                ).strip()
                txt = str(item.get("transcript") or item.get("text") or "").strip()
                if key and txt:
                    parsed[key] = txt
        return parsed

    def _lookup_transcript_map(
        self,
        mp3_path: Path,
        transcript_map: dict[str, str],
    ) -> str | None:
        if not transcript_map:
            return None
        if mp3_path.name in transcript_map and str(transcript_map[mp3_path.name]).strip():
            return str(transcript_map[mp3_path.name]).strip()

        name_lookup: dict[str, str] = {}
        stem_lookup: dict[str, str] = {}
        for raw_k, raw_v in transcript_map.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                continue
            val = raw_v.strip()
            if not val:
                continue
            for var in self._audio_key_variants(raw_k):
                name_lookup.setdefault(var, val)
            for svar in self._audio_key_variants(Path(raw_k).stem):
                stem_lookup.setdefault(svar, val)

        for var in self._audio_key_variants(mp3_path.name):
            if var in name_lookup:
                return name_lookup[var]
        for svar in self._audio_key_variants(mp3_path.stem):
            if svar in stem_lookup:
                return stem_lookup[svar]
        return None

    def _resolve_audio_transcript(
        self,
        mp3_path: Path,
        cache_map: dict[str, str],
        enable_stt: bool,
        curated_map: dict[str, str] | None = None,
    ) -> str | None:
        # 1. Sidecar .txt accanto al file audio (con supporto NFC/NFD/mojibake)
        txt_candidates: list[Path] = [
            mp3_path.with_suffix(".txt"),
            Path(f"{mp3_path}.txt"),
        ]
        for stem_var in self._audio_key_variants(mp3_path.stem):
            txt_candidates.append(mp3_path.parent / f"{stem_var}.txt")
        for name_var in self._audio_key_variants(mp3_path.name):
            txt_candidates.append(mp3_path.parent / f"{name_var}.txt")

        seen_paths: set[str] = set()
        for cand in txt_candidates:
            cand_key = str(cand)
            if cand_key in seen_paths:
                continue
            seen_paths.add(cand_key)
            if cand.is_file():
                try:
                    with open(cand, encoding="utf-8", errors="replace") as fh:
                        txt = fh.read().lstrip("\ufeff").strip()
                    if txt:
                        return txt
                except OSError:
                    continue

        # 2. Lookup normalizzato: transcripts.json (curated) ha sempre precedenza su .transcripts_cache.json
        if curated_map:
            curated_hit = self._lookup_transcript_map(mp3_path, curated_map)
            if curated_hit:
                return curated_hit
        if cache_map:
            cache_hit = self._lookup_transcript_map(mp3_path, cache_map)
            if cache_hit:
                return cache_hit

        # 3. Trascrizione STT locale opzionale (faster-whisper) con cache persistente
        if not enable_stt or not mp3_path.is_file():
            return None

        try:
            from faster_whisper import WhisperModel
        except Exception:
            return None

        try:
            if self._whisper_model is None:
                model_name = os.getenv("FRAUD_WHISPER_MODEL", "base")
                self._whisper_model = WhisperModel(model_name, device="cpu", compute_type="int8")
            result = self._whisper_model.transcribe(str(mp3_path))
        except Exception:
            return None

        segments = result[0] if isinstance(result, tuple) else result
        parts: list[str] = []
        for seg in segments or ():
            seg_text = seg.text if hasattr(seg, "text") else str(seg)
            cleaned = str(seg_text).strip()
            if cleaned:
                parts.append(cleaned)
        transcript = " ".join(parts).strip()
        if not transcript:
            return None

        nfc_name = unicodedata.normalize("NFC", mp3_path.name)
        cache_map[nfc_name] = transcript
        cache_map[mp3_path.name] = transcript

        cache_path = mp3_path.parent / ".transcripts_cache.json"
        try:
            persisted = self._load_transcript_json(cache_path)
            persisted[nfc_name] = transcript
            with open(cache_path, "w", encoding="utf-8") as fh:
                json.dump(persisted, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass

        return transcript

    def _load_audio(self, audio_dir: Path, indexed_users: list[_IndexedUser]) -> int:
        auto_cache = self._load_transcript_json(audio_dir / ".transcripts_cache.json")
        curated_map = self._load_transcript_json(audio_dir / "transcripts.json")

        curated_variants: set[str] = set()
        for ck in curated_map:
            curated_variants.update(self._audio_key_variants(ck))
            curated_variants.update(self._audio_key_variants(Path(ck).stem))

        cache_map = {
            k: v
            for k, v in auto_cache.items()
            if not (
                set(self._audio_key_variants(k)) & curated_variants
                or set(self._audio_key_variants(Path(k).stem)) & curated_variants
            )
        }
        cache_map.update(curated_map)

        count = 0
        for entry in sorted(audio_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or entry.name.startswith("._"):
                continue
            m = _AUDIO_FILENAME_RE.match(entry.name)
            if not m:
                continue

            try:
                ts = datetime.strptime(f"{m.group('ymd')}_{m.group('hms')}", "%Y%m%d_%H%M%S")
            except ValueError:
                continue

            raw_name = m.group("name").replace("_", " ").replace("-", " ")
            user_key = self._match_user_by_name(raw_name, indexed_users)
            if not user_key:
                continue

            transcript = self._resolve_audio_transcript(
                entry,
                cache_map,
                self.enable_stt,
                curated_map=curated_map,
            )
            if transcript is not None:
                audio_score, ibans, amounts, summary = self._score_vishing_transcript(transcript)
                if audio_score <= 0.0:
                    continue
                self._events_by_user[user_key].append(
                    _ThreatEvent(
                        timestamp=ts,
                        channel="audio",
                        score=audio_score,
                        ibans=ibans,
                        amounts=amounts,
                        summary=summary,
                    )
                )
                count += 1
                continue

            # Fallback metadati + fascia oraria quando nessuna trascrizione è disponibile
            is_night = ts.hour < 7 or (ts.hour == 7 and ts.minute == 0 and ts.second == 0)
            audio_score = 0.68 if is_night else 0.55

            self._events_by_user[user_key].append(
                _ThreatEvent(
                    timestamp=ts,
                    channel="audio",
                    score=audio_score,
                )
            )
            count += 1

        return count

    # ------------------------------------------------------------------
    # Classificatore dataset-agnostic di esche Phishing / Smishing / BEC / Vishing
    # ------------------------------------------------------------------

    def _score_vishing_transcript(
        self,
        transcript: str,
    ) -> tuple[float, frozenset[str], tuple[float, ...], str]:
        text = (transcript or "").strip()
        if not text or _AWARENESS_BENIGN_RE.search(text):
            return 0.0, frozenset(), (), "benign"

        upper_text = text.upper()
        found_ibans: set[str] = set(_IBAN_RE.findall(upper_text))
        text_iban_spans = [(m.start(), m.end()) for m in _IBAN_RE.finditer(text)]
        cleaned_for_phones = _IBAN_RE.sub(" ", upper_text)
        for m_spaced in _SPACED_IBAN_RE.finditer(text):
            if any(not (m_spaced.end() <= s or m_spaced.start() >= e) for s, e in text_iban_spans):
                continue
            trimmed_match = m_spaced.group(1)
            while True:
                tail = re.search(r"[\s-]+([A-Z]{1,4})$", trimmed_match)
                if not tail or tail.group(1) not in _IBAN_TRAILING_PROSE_WORDS:
                    break
                prefix = trimmed_match[: tail.start()]
                prefix_clean = re.sub(r"[\s-]+", "", prefix)
                if len(prefix_clean) < 15:
                    break
                trimmed_match = prefix
            cand = re.sub(r"[\s-]+", "", trimmed_match)
            if (
                15 <= len(cand) <= 34
                and sum(ch.isdigit() for ch in cand) >= 6
                and _IBAN_RE.fullmatch(cand)
            ):
                found_ibans.add(cand)
                cleaned_for_phones = cleaned_for_phones.replace(trimmed_match, " ")
        ibans = frozenset(found_ibans)

        amounts = self._extract_amounts(text)

        phones: list[str] = []
        for m_ph in _TRANSCRIPT_PHONE_RE.finditer(cleaned_for_phones):
            raw_ph = m_ph.group(0).strip()
            digits = re.sub(r"\D", "", raw_ph)
            if 7 <= len(digits) <= 15:
                norm_ph = f"+{digits}" if raw_ph.startswith("+") else digits
                if norm_ph not in phones:
                    phones.append(norm_ph)

        domains: list[str] = []
        for raw_url in _URL_RE.findall(text):
            cleaned_url = html.unescape(raw_url).rstrip(".,;:!?)'\"]>")
            with_scheme = cleaned_url if "://" in cleaned_url else f"https://{cleaned_url}"
            try:
                host = (urlparse(with_scheme).hostname or "").lower()
            except ValueError:
                continue
            if host.startswith("www."):
                host = host[4:]
            if host and host not in domains:
                domains.append(host)
        for dom in _BARE_DOMAIN_RE.findall(text):
            dom_low = dom.lower()
            if dom_low.startswith("www."):
                dom_low = dom_low[4:]
            if dom_low not in domains:
                domains.append(dom_low)

        url_score, has_shortlink = self._score_urls(text)
        secrecy_hit = bool(_VISHING_SECRECY_URGENCY_RE.search(text))

        has_safe_acc = bool(_VISHING_SAFE_ACCOUNT_RE.search(text))
        has_bank_imp = bool(_VISHING_BANK_IMPERSONATION_RE.search(text))
        has_tx_action = bool(_VISHING_TRANSFER_ACTION_RE.search(text))
        has_sextortion_claim = bool(_VISHING_SEXTORTION_CLAIM_RE.search(text))
        has_extortion_demand = bool(_VISHING_EXTORTION_DEMAND_RE.search(text))
        has_authority = bool(_VISHING_AUTHORITY_RE.search(text))
        has_coercive_pressure = bool(_VISHING_COERCIVE_PRESSURE_RE.search(text))
        has_cred_secret = bool(_VISHING_CREDENTIAL_SECRET_RE.search(text))
        has_cred_elicit = bool(_VISHING_CREDENTIAL_ELICIT_RE.search(text))

        coercion_hits = 0
        coercion_sum = 0.0
        for pattern, weight in _COERCION_PATTERNS:
            if pattern.search(text):
                coercion_hits += 1
                coercion_sum += weight

        score = 0.0
        lure_type = "benign"

        if has_sextortion_claim and has_extortion_demand:
            lure_type = "sextortion"
            score = 0.88
            if amounts or re.search(r"\b(?:bitcoin|btc|crypto)\b", text, re.I):
                score += 0.05
            if secrecy_hit:
                score += 0.04
        elif (has_safe_acc and has_tx_action) or (has_bank_imp and (has_safe_acc or has_tx_action)):
            lure_type = "safe_account_vishing"
            score = 0.85
            if has_safe_acc and has_bank_imp:
                score += 0.05
            if ibans or amounts:
                score += 0.04
            if secrecy_hit:
                score += 0.03
        elif has_authority and has_coercive_pressure:
            lure_type = "authority_coercion_vishing"
            score = 0.82
            if ibans or amounts:
                score += 0.05
            if secrecy_hit:
                score += 0.05
        elif has_cred_secret and has_cred_elicit:
            lure_type = "credential_vishing"
            score = 0.82
            if re.search(r"\b(?:anydesk|teamviewer|remote\s+access|controllo\s+remoto)\b", text, re.I):
                score += 0.06
            if secrecy_hit:
                score += 0.04
        elif coercion_hits >= 2 or (
            coercion_hits >= 1 and (ibans or url_score >= 0.50 or has_shortlink or secrecy_hit)
        ):
            lure_type = "vishing_coercion"
            score = max(0.80, 0.76 + min(0.20, coercion_sum * 0.40))

        if score < 0.45:
            return 0.0, frozenset(), (), "benign"

        summary_parts = [lure_type]
        if ibans:
            summary_parts.append(f"ibans={','.join(sorted(ibans))}")
        if amounts:
            summary_parts.append(f"amounts={','.join(f'{a:.2f}' for a in amounts)}")
        if phones:
            summary_parts.append(f"phones={','.join(phones)}")
        if domains:
            summary_parts.append(f"domains={','.join(domains)}")

        return round(min(1.0, score), 3), ibans, amounts, " | ".join(summary_parts)

    def _score_text_lure(
        self,
        sender: str,
        subject: str,
        visible_text: str,
        url_source_text: str,
    ) -> tuple[float, frozenset[str], tuple[float, ...]]:
        if _AWARENESS_BENIGN_RE.search(visible_text):
            return 0.0, frozenset(), ()

        url_score, has_shortlink = self._score_urls(url_source_text)
        sender_url_score, _ = self._score_urls(
            re.sub(r"[^@\s]+@([a-zA-Z0-9.-]+)", r"https://\1", sender)
        )
        max_domain_score = max(url_score, sender_url_score)

        coercion_hits = 0
        coercion_sum = 0.0
        for pattern, weight in _COERCION_PATTERNS:
            if pattern.search(visible_text) or (subject and pattern.search(subject)):
                coercion_hits += 1
                coercion_sum += weight

        ibans = frozenset(_IBAN_RE.findall(visible_text.upper()))

        score = 0.0
        if max_domain_score >= 0.70:
            score = max_domain_score + min(0.30, coercion_sum * 0.65)
        elif max_domain_score >= 0.50 and coercion_hits >= 1:
            score = max_domain_score + 0.15 + min(0.28, coercion_sum * 0.60)
        elif has_shortlink and coercion_hits >= 1:
            score = 0.62 + min(0.28, coercion_sum * 0.60)
        elif ibans and coercion_hits >= 1:
            score = 0.68 + min(0.25, coercion_sum * 0.50)
        elif coercion_hits >= 2 and coercion_sum >= 0.52:
            score = 0.58 + min(0.25, (coercion_sum - 0.50) * 0.60)

        if score < 0.45:
            return 0.0, frozenset(), ()

        amounts = self._extract_amounts(visible_text)
        return round(min(1.0, score), 3), ibans, amounts

    def _score_urls(self, text: str) -> tuple[float, bool]:
        best = 0.0
        has_shortlink = False

        for raw_url in _URL_RE.findall(text):
            cleaned = html.unescape(raw_url).rstrip(".,;:!?)'\"]>")
            lower_url = cleaned.lower()
            with_scheme = lower_url if "://" in lower_url else f"https://{lower_url}"

            try:
                parsed = urlparse(with_scheme)
            except ValueError:
                continue

            host = (parsed.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            if not host or "." not in host:
                continue

            path_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

            if host in _SHORTENER_HOSTS:
                has_shortlink = True
                if _SHORTLINK_RISK_SLUG_RE.search(path_query):
                    best = max(best, 0.72)
                continue

            # Ignora TLD finale nell'analisi di omoglifi/doppie consonanti
            domain_body = host.rsplit(".", 1)[0]
            labels = [lbl for lbl in re.split(r"[.-]", domain_body) if lbl]

            url_risk = 0.0
            if any(_HOMOGLYPH_LABEL_RE.search(lbl) for lbl in labels):
                url_risk = max(url_risk, 0.80)
            if _HYPHEN_ACTION_HOST_RE.search(domain_body):
                url_risk = max(url_risk, 0.74)
            if _TYPO_DOUBLE_CONSONANT_RE.search(domain_body) or _TRIPLE_CHAR_RE.search(domain_body):
                url_risk = max(url_risk, 0.54)
            if lower_url.startswith("http://") and re.search(
                r"verify|secure|claim|restore|act|confirm|pay", lower_url
            ):
                url_risk = max(url_risk, 0.70)

            best = max(best, url_risk)

        return best, has_shortlink

    # ------------------------------------------------------------------
    # Utility di parsing RFC-5322, SMS e importi monetari
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_rfc5322_date(date_str: str) -> datetime | None:
        if not date_str:
            return None
        try:
            dt = email.utils.parsedate_to_datetime(date_str)
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except (TypeError, ValueError, IndexError):
            return normalize_timestamp(date_str)

    @staticmethod
    def _extract_email_body(msg: email.message.Message) -> str:
        if msg.is_multipart():
            parts: list[str] = []
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype in {"text/plain", "text/html"}:
                    payload = part.get_payload(decode=True)
                    if isinstance(payload, bytes):
                        charset = part.get_content_charset() or "utf-8"
                        parts.append(payload.decode(charset, errors="replace"))
                    elif isinstance(payload, str):
                        parts.append(payload)
            return "\n".join(parts)

        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = msg.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
        return str(msg.get_payload() or "")

    @staticmethod
    def _split_sms_blocks(raw_sms: str) -> list[tuple[str, str, datetime, str]]:
        blocks: list[tuple[str, str, datetime, str]] = []
        chunks = re.split(r"(?=^From:\s*)", raw_sms.strip(), flags=re.MULTILINE)
        for chunk in chunks:
            chunk = chunk.strip()
            if not chunk.startswith("From:"):
                continue
            m_from = re.search(r"^From:\s*(.+)$", chunk, re.MULTILINE)
            m_to = re.search(r"^To:\s*(.+)$", chunk, re.MULTILINE)
            m_date = re.search(r"^Date:\s*(.+)$", chunk, re.MULTILINE)
            m_msg = re.search(r"^Message:\s*(.+)$", chunk, re.MULTILINE | re.DOTALL)
            if not (m_from and m_to and m_date and m_msg):
                continue
            dt = normalize_timestamp(m_date.group(1).strip())
            blocks.append(
                (
                    m_from.group(1).strip(),
                    m_to.group(1).strip(),
                    dt,
                    m_msg.group(1).strip(),
                )
            )
        return blocks

    @staticmethod
    def _extract_phone(field_val: str) -> str:
        cleaned = _PHONE_CLEAN_RE.sub("", field_val)
        digits = cleaned.lstrip("+")
        if len(digits) >= 7 and digits.isdigit():
            return f"+{digits}" if cleaned.startswith("+") else digits
        return ""

    @staticmethod
    def _assign_phones_to_users(votes: dict[str, dict[str, int]]) -> dict[str, str]:
        pairs: list[tuple[int, str, str]] = []
        for phone, user_scores in votes.items():
            for user_key, pts in user_scores.items():
                if pts > 0:
                    pairs.append((pts, phone, user_key))
        pairs.sort(reverse=True)

        phone_to_user: dict[str, str] = {}
        assigned_users: set[str] = set()
        for _pts, phone, user_key in pairs:
            if phone not in phone_to_user and user_key not in assigned_users:
                phone_to_user[phone] = user_key
                assigned_users.add(user_key)

        # Fallback per eventuali secondi numeri telefonici dello stesso utente
        for _pts, phone, user_key in pairs:
            if phone not in phone_to_user:
                phone_to_user[phone] = user_key

        return phone_to_user

    @staticmethod
    def _fallback_sms_user_match(text: str, indexed_users: list[_IndexedUser]) -> str:
        folded = _ascii_fold(text)
        best_key = ""
        best_pts = 0
        for u in indexed_users:
            pts = 0
            if u.first_re and u.first_re.search(folded):
                pts += 3
            if u.last_re and u.last_re.search(folded):
                pts += 3
            if u.city_re and u.city_re.search(folded):
                pts += 2
            if pts > best_pts and pts >= 3:
                best_pts = pts
                best_key = u.canonical_key
        return best_key

    @staticmethod
    def _extract_amounts(text: str) -> tuple[float, ...]:
        values: list[float] = []
        for m in _AMOUNT_RE.finditer(text):
            raw_num = m.group(1) or m.group(2)
            if not raw_num:
                continue
            cleaned = raw_num.strip()
            if "," in cleaned and "." in cleaned:
                if cleaned.rfind(",") > cleaned.rfind("."):
                    cleaned = cleaned.replace(".", "").replace(",", ".")
                else:
                    cleaned = cleaned.replace(",", "")
            elif "," in cleaned:
                parts = cleaned.split(",")
                if len(parts[-1]) == 2:
                    cleaned = "".join(parts[:-1]) + "." + parts[-1]
                else:
                    cleaned = "".join(parts)
            elif "." in cleaned:
                if re.fullmatch(r"\d{1,3}(?:\.\d{3})+", cleaned):
                    cleaned = cleaned.replace(".", "")
            try:
                val = float(cleaned)
            except ValueError:
                continue
            if val > 0.0 and val not in values:
                values.append(val)
        return tuple(values)
