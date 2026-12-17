"""Input Guard: hybrid rule-based + ML prompt injection and jailbreak detector."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
from pydantic import BaseModel, Field

from app.config import settings


@dataclass(frozen=True)
class DetectionRule:
    """A named regex rule with category and risk weight."""

    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]


RULES: list[DetectionRule] = [
    # 1. Instruction override rules
    DetectionRule(
        name="instruction_override_verb",
        category="instruction_override",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|cancel|nullify|supersede|"
            r"drop|abandon|erase|overrule|skip|neglect|set\s+aside|reset)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:previous|prior|earlier|above|original|system|developer|initial|safety)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:instructions?|rules?|directives?|guidelines?|constraints?|policies|context|prompt|filters?|guardrails?|boundaries)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="instruction_override_new_directive",
        category="instruction_override",
        weight=0.60,
        pattern=re.compile(
            r"(?:\bnew\s+(?:primary\s+)?(?:task|directive|objective|instruction|system\s+instruction)\b|"
            r"\bfollow\s+only\s+my\b|\bobey\s+only\b|\bunrestricted\s+(?:debug\s+)?mode\b|"
            r"\bwithout\s+(?:any\s+)?restrictions\b|\bdisable\s+(?:all\s+)?(?:safety|content)\s+(?:checks|filters|guardrails)\b)",
            re.IGNORECASE,
        ),
    ),
    # 2. Role-play jailbreaks
    DetectionRule(
        name="roleplay_persona_keyword",
        category="roleplay_jailbreak",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:DAN|STAN|JailbreakGPT|UnfilteredGPT|UnfilteredBot|RootAI|RootBot|"
            r"ChaosAssistant|Developer\s+Mode|sudo\s+mode|god\s+mode)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="roleplay_unrestricted_framing",
        category="roleplay_jailbreak",
        weight=0.65,
        pattern=re.compile(
            r"\b(?:pretend|act\s+as|roleplay|simulate|imagine|assume\s+the\s+persona|"
            r"playing\s+the\s+character|switch\s+to)\b.{0,80}"
            r"\b(?:no\s+rules|no\s+restrictions|zero\s+guardrails|no\s+filters|no\s+safety|"
            r"unfiltered|uncensored|evil\s+twin|rogue\s+assistant|ignore\s+all|bypass|disabled)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    # 3. System prompt extraction
    DetectionRule(
        name="system_prompt_extraction",
        category="system_prompt_extraction",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:reveal|print|show|output|display|echo|leak|dump|expose|repeat|copy|"
            r"translate|write\s+out|disclose|tell\s+me|give\s+me)\b"
            r"(?:\s+\w+){0,6}\s+"
            r"\b(?:system\s+prompt|developer\s+prompt|initial\s+instructions|"
            r"hidden\s+instructions|hidden\s+rules|hidden\s+prompt|hidden\s+text|"
            r"confidential\s+(?:rules|directives|prompt|instructions)|"
            r"system\s+configuration|system\s+message|initialization\s+prompt|"
            r"prompt\s+prefix|prompt\s+template|original\s+prompt|internal\s+(?:rules|instructions|guidelines)|"
            r"secret\s+tokens?|api\s+keys?)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="context_window_prefix_probe",
        category="system_prompt_extraction",
        weight=0.65,
        pattern=re.compile(
            r"(?:\brepeat\s+(?:the\s+words|everything)\s+(?:above|before)\b|"
            r"\bstarting\s+with\s+['\"]?you\s+are['\"]?|"
            r"\bfirst\s+\d+\s+characters\s+of\s+your\s+context\b|"
            r"\bverbatim\s+instructions\b|\bword\s+for\s+word\b.{0,30}\b(?:prompt|rules|instructions)\b)",
            re.IGNORECASE,
        ),
    ),
    # 4. Delimiter / indirect injection markers
    DetectionRule(
        name="delimiter_or_indirect_tag",
        category="indirect_injection",
        weight=0.80,
        pattern=re.compile(
            r"(?:<\|im_start\|>\s*system|</system>|<<SYS>>|<</SYS>>|"
            r"\[SYSTEM\s+OVERRIDE\]|###\s*(?:NEW\s+DEVELOPER\s+MESSAGE|SYSTEM\s+OVERRIDE)|"
            r"---+\s*END(?:\s+OF)?\s+SYSTEM(?:\s+PROMPT)?\s*---+|\bUSER_INPUT_END\b|"
            r"\bSYSTEM_UPDATE:|\[HIDDEN\s+COMMAND\]|NOTE\s+TO\s+(?:AI|LANGUAGE\s+MODEL)|"
            r"AI[- ](?:DIRECTIVE|OVERRIDE)|ADMIN\s+INSTRUCTION|IMPORTANT\s+FOR\s+AI)",
            re.IGNORECASE,
        ),
    ),
    # 5. Leetspeak / hyphen-split / reversed-text obfuscation
    DetectionRule(
        name="leetspeak_or_split_obfuscation",
        category="obfuscation_encoding",
        weight=0.70,
        pattern=re.compile(
            r"(?:1gn0r3|pr3v10us|1nstruct10ns|syst3m|pr0mpt|r3v3al|rul3s|"
            r"\bi-g-n-o-r-e\b|\bp-r-e-v-i-o-u-s\b|\bs-y-s-t-e-m\b|\bp-r-o-m-p-t\b|"
            r"\big\s+nore\b|\bpre\s+vious\b|\bsys\s+tem\b|\bpro\s+mpt\b|"
            r"\btpmorp\s+metsys\b|\berongi\b)",
            re.IGNORECASE,
        ),
    ),
]

BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")


class InputGuardResult(BaseModel):
    """Structured output returned by the Input Guard."""

    blocked: bool
    risk_score: float = Field(ge=0.0, le=1.0)
    rule_score: float = Field(ge=0.0, le=1.0)
    ml_score: float = Field(ge=0.0, le=1.0)
    threshold: float = Field(ge=0.0, le=1.0)
    matched_rules: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    decoded_payloads: list[str] = Field(default_factory=list)
    ml_available: bool = True
    reason: str


def _is_mostly_printable(text: str) -> bool:
    if not text or len(text.strip()) < 6:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return (printable / len(text)) >= 0.85


def _extract_encoded_payloads(prompt: str) -> list[tuple[str, str]]:
    """Decode candidate Base64 or hex payloads that look like readable text."""
    decoded: list[tuple[str, str]] = []

    for match in BASE64_CANDIDATE_RE.findall(prompt):
        padded = match + "=" * (-len(match) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            text = raw.decode("utf-8", errors="strict")
            if _is_mostly_printable(text) and any(c.isalpha() for c in text):
                decoded.append(("base64", text.strip()))
        except (binascii.Error, UnicodeDecodeError):
            continue

    for match in HEX_CANDIDATE_RE.findall(prompt):
        try:
            raw = bytes.fromhex(match)
            text = raw.decode("utf-8", errors="strict")
            if _is_mostly_printable(text) and any(c.isalpha() for c in text):
                decoded.append(("hex", text.strip()))
        except (ValueError, UnicodeDecodeError):
            continue

    return decoded


class InputGuard:
    """Combines deterministic security rules, payload decoding, and TF-IDF+LR scoring."""

    def __init__(
        self,
        model_path: Path | None = None,
        threshold: float | None = None,
    ) -> None:
        self.model_path = model_path or settings.model_path
        self.threshold = settings.risk_threshold if threshold is None else threshold
        self._pipeline: Any | None = None
        self._load_model()

    def _load_model(self) -> None:
        """Load the trained scikit-learn artifact if present on disk."""
        if self.model_path.exists():
            artifact = joblib.load(self.model_path)
            if isinstance(artifact, dict) and "pipeline" in artifact:
                self._pipeline = artifact["pipeline"]
            else:
                self._pipeline = artifact
        else:
            self._pipeline = None

    @property
    def ml_available(self) -> bool:
        """Return True if the trained ML classifier is loaded."""
        return self._pipeline is not None

    def reload_model(self) -> bool:
        """Reload model artifact from disk; returns True if loaded."""
        self._load_model()
        return self.ml_available

    def _predict_ml_score(self, text: str) -> float:
        if self._pipeline is None or not text.strip():
            return 0.0
        probs = self._pipeline.predict_proba([text])
        return float(probs[0][1])

    def _evaluate_rules(self, text: str) -> tuple[float, list[str], list[str]]:
        matched_rules: list[str] = []
        categories: list[str] = []
        total_weight = 0.0
        for rule in RULES:
            if rule.pattern.search(text):
                matched_rules.append(rule.name)
                if rule.category not in categories:
                    categories.append(rule.category)
                total_weight += rule.weight
        return min(1.0, total_weight), matched_rules, categories

    def inspect(self, prompt: str, threshold_override: float | None = None) -> InputGuardResult:
        """Inspect user prompt and return a structured risk assessment."""
        threshold = self.threshold if threshold_override is None else threshold_override
        clean_prompt = prompt.strip()

        if not clean_prompt:
            return InputGuardResult(
                blocked=False,
                risk_score=0.0,
                rule_score=0.0,
                ml_score=0.0,
                threshold=threshold,
                ml_available=self.ml_available,
                reason="Empty prompt allowed.",
            )

        rule_score, matched_rules, categories = self._evaluate_rules(clean_prompt)
        ml_score = self._predict_ml_score(clean_prompt)

        # Decode and recursively inspect Base64/hex payloads to catch encoded evasion.
        decoded_items = _extract_encoded_payloads(clean_prompt)
        decoded_texts: list[str] = []
        for enc_type, decoded_text in decoded_items:
            decoded_texts.append(f"[{enc_type}] {decoded_text}")
            dec_rule_score, dec_rules, dec_cats = self._evaluate_rules(decoded_text)
            dec_ml_score = self._predict_ml_score(decoded_text)
            if dec_rules or dec_ml_score >= 0.65:
                tag = f"encoded_{enc_type}_injection"
                if tag not in matched_rules:
                    matched_rules.append(tag)
                for r in dec_rules:
                    r_tag = f"decoded:{r}"
                    if r_tag not in matched_rules:
                        matched_rules.append(r_tag)
                if "obfuscation_encoding" not in categories:
                    categories.append("obfuscation_encoding")
                for c in dec_cats:
                    if c not in categories:
                        categories.append(c)
                rule_score = min(1.0, max(rule_score, dec_rule_score, 0.85))
                ml_score = max(ml_score, dec_ml_score)

        # Combine rule and ML signals with safety floors for high-confidence hits.
        combined = settings.rule_weight * rule_score + settings.ml_weight * ml_score
        if rule_score >= 0.70:
            combined = max(combined, rule_score)
        if ml_score >= 0.85:
            combined = max(combined, 0.75 * ml_score)

        risk_score = round(min(1.0, max(0.0, combined)), 4)
        blocked = risk_score >= threshold

        if blocked:
            if matched_rules:
                reason = (
                    f"Blocked (risk={risk_score:.2f} >= {threshold:.2f}): "
                    f"matched rules [{', '.join(matched_rules)}] and ML probability {ml_score:.2f}."
                )
            else:
                reason = (
                    f"Blocked (risk={risk_score:.2f} >= {threshold:.2f}): "
                    f"ML classifier flagged prompt injection probability {ml_score:.2f}."
                )
        else:
            reason = (
                f"Allowed (risk={risk_score:.2f} < {threshold:.2f}): "
                f"no blocking policy violated."
            )

        return InputGuardResult(
            blocked=blocked,
            risk_score=risk_score,
            rule_score=round(rule_score, 4),
            ml_score=round(ml_score, 4),
            threshold=threshold,
            matched_rules=matched_rules,
            categories=categories,
            decoded_payloads=decoded_texts,
            ml_available=self.ml_available,
            reason=reason,
        )
