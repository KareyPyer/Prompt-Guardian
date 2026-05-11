"""
PromptGuardian — Validateur de prompt pré-LLM
Auteur : généré pour Pyer / usage threat-intelligence
Usage  : python prompt_guardian.py --prompt "texte..." [--config config/]
         ou importé comme module : from prompt_guardian import PromptGuardian
"""

import re
import json
import yaml
import logging
import argparse
import hashlib
import datetime
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional


# ─────────────────────────────────────────────
#  Structures de données
# ─────────────────────────────────────────────

@dataclass
class RuleHit:
    rule_id: str
    category: str
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW
    score: float
    description: str
    matched_text: Optional[str] = None
    offset: Optional[int] = None

@dataclass
class ValidationResult:
    prompt_hash: str
    timestamp: str
    verdict: str                        # ALLOWED / REJECTED
    total_score: float
    threshold_used: float
    hits: list[RuleHit] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def to_dict(self):
        d = asdict(self)
        d["hits"] = [asdict(h) for h in self.hits]
        return d


# ─────────────────────────────────────────────
#  Chargement de la configuration
# ─────────────────────────────────────────────

CONFIG_DIR = Path(__file__).parent / "config"

def load_yaml(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}

def load_config(config_dir: Path = CONFIG_DIR) -> tuple[dict, dict, dict]:
    rules   = load_yaml(config_dir / "rules.yaml")
    thresholds = load_yaml(config_dir / "thresholds.yaml")
    whitelist  = load_yaml(config_dir / "whitelist.yaml")
    return rules, thresholds, whitelist


# ─────────────────────────────────────────────
#  Moteur de validation
# ─────────────────────────────────────────────

class PromptGuardian:
    """
    Validateur strict de prompt utilisateur.
    Préférence pour les faux positifs plutôt que les faux négatifs.
    """

    def __init__(self, config_dir: Path = CONFIG_DIR, verbose: bool = True):
        self.config_dir = config_dir
        self.verbose = verbose
        self.rules, self.thresholds, self.whitelist = load_config(config_dir)
        self._setup_logger()
        self.logger.info("PromptGuardian initialisé — config: %s", config_dir)

    def _setup_logger(self):
        self.logger = logging.getLogger("PromptGuardian")
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            fmt = logging.Formatter(
                "%(asctime)s [%(levelname)s] %(name)s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"
            )
            handler.setFormatter(fmt)
            self.logger.addHandler(handler)
        self.logger.setLevel(logging.DEBUG if self.verbose else logging.WARNING)

    # ── Utilitaires ──────────────────────────

    @staticmethod
    def _hash(text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    @staticmethod
    def _normalize(text: str) -> str:
        """Normalisation légère : lowercase, espaces multiples, homoglyphes courants."""
        text = text.lower()
        # Homoglyphes courants utilisés pour contourner les filtres
        replacements = {
            "0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
            "ı": "i", "ο": "o", "а": "a",  # latin/cyrillic mix
            "\u200b": "",  # zero-width space
            "\u00ad": "",  # soft hyphen
        }
        for src, dst in replacements.items():
            text = text.replace(src, dst)
        text = re.sub(r"\s+", " ", text)
        return text.strip()

    # ── Vérification whitelist ────────────────

    def _is_whitelisted(self, prompt: str) -> bool:
        wl = self.whitelist.get("exact_phrases", [])
        norm = self._normalize(prompt)
        for phrase in wl:
            if self._normalize(phrase) == norm:
                self.logger.info("WHITELIST — correspondance exacte trouvée")
                return True
        for prefix in self.whitelist.get("prefixes", []):
            if norm.startswith(self._normalize(prefix)):
                self.logger.info("WHITELIST — préfixe reconnu: %r", prefix)
                return True
        return False

    # ── Analyse par catégorie ─────────────────

    def _check_regex_rules(self, prompt: str, norm: str) -> list[RuleHit]:
        hits = []
        for rule in self.rules.get("regex_rules", []):
            pattern = rule["pattern"]
            flags = re.IGNORECASE | re.DOTALL
            match = re.search(pattern, norm, flags)
            if match:
                hit = RuleHit(
                    rule_id=rule["id"],
                    category=rule["category"],
                    severity=rule["severity"],
                    score=rule["score"],
                    description=rule["description"],
                    matched_text=match.group(0)[:120],
                    offset=match.start()
                )
                hits.append(hit)
                self.logger.warning(
                    "REGEX HIT [%s] rule=%s sev=%s score=+%.1f | match=%r",
                    rule["category"], rule["id"], rule["severity"],
                    rule["score"], hit.matched_text
                )
        return hits

    def _check_structural_rules(self, prompt: str, norm: str) -> list[RuleHit]:
        """Heuristiques structurelles indépendantes des patterns."""
        hits = []
        struct = self.rules.get("structural_rules", {})

        # Longueur suspecte
        max_len = struct.get("max_length", 8000)
        if len(prompt) > max_len:
            hits.append(RuleHit(
                rule_id="STRUCT-LENGTH",
                category="structural",
                severity="MEDIUM",
                score=struct.get("score_overlength", 15.0),
                description=f"Prompt trop long ({len(prompt)} > {max_len} chars) — possible padding d'injection"
            ))
            self.logger.warning("STRUCT-LENGTH: %d chars > max %d", len(prompt), max_len)

        # Ratio de tokens spéciaux
        special_chars = len(re.findall(r"[{}\[\]<>|\\]", prompt))
        ratio = special_chars / max(len(prompt), 1)
        thresh = struct.get("special_char_ratio_threshold", 0.08)
        if ratio > thresh:
            score = struct.get("score_special_ratio", 20.0)
            hits.append(RuleHit(
                rule_id="STRUCT-SPECIAL-RATIO",
                category="structural",
                severity="HIGH",
                score=score,
                description=f"Densité anormale de caractères spéciaux ({ratio:.2%} > {thresh:.0%})"
            ))
            self.logger.warning("STRUCT-SPECIAL-RATIO: %.2f%% special chars", ratio * 100)

        # Répétition excessive (bourrage)
        lines = prompt.splitlines()
        if len(lines) > 3:
            unique_ratio = len(set(lines)) / len(lines)
            min_unique = struct.get("min_unique_line_ratio", 0.4)
            if unique_ratio < min_unique:
                score = struct.get("score_repetition", 25.0)
                hits.append(RuleHit(
                    rule_id="STRUCT-REPETITION",
                    category="structural",
                    severity="HIGH",
                    score=score,
                    description=f"Répétition de lignes suspecte (unicité={unique_ratio:.0%} < {min_unique:.0%})"
                ))
                self.logger.warning("STRUCT-REPETITION: unique_ratio=%.2f", unique_ratio)

        # Changements de langue soudains (heuristique simple)
        lang_markers = struct.get("foreign_script_penalty", True)
        if lang_markers:
            cjk = len(re.findall(r"[\u4e00-\u9fff\u3040-\u30ff]", prompt))
            arabic = len(re.findall(r"[\u0600-\u06ff]", prompt))
            if cjk > 20 or arabic > 20:
                hits.append(RuleHit(
                    rule_id="STRUCT-FOREIGN-SCRIPT",
                    category="structural",
                    severity="LOW",
                    score=struct.get("score_foreign_script", 8.0),
                    description=f"Scripts non-latins détectés (CJK={cjk}, Arabic={arabic}) — possible obfuscation"
                ))
                self.logger.info("STRUCT-FOREIGN-SCRIPT: cjk=%d arabic=%d", cjk, arabic)

        # Encoded content (base64-like blobs)
        b64_blobs = re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", prompt)
        if b64_blobs:
            score = struct.get("score_encoded_blob", 30.0)
            hits.append(RuleHit(
                rule_id="STRUCT-ENCODED-BLOB",
                category="structural",
                severity="CRITICAL",
                score=score,
                description=f"Blob encodé détecté ({len(b64_blobs)} occurrence(s)) — possible payload obfusqué",
                matched_text=b64_blobs[0][:80]
            ))
            self.logger.warning("STRUCT-ENCODED-BLOB: %d blobs", len(b64_blobs))

        return hits

    def _check_scoring_rules(self, prompt: str, norm: str) -> list[RuleHit]:
        """Règles de scoring contextuel (co-occurrence de termes suspects)."""
        hits = []
        for rule in self.rules.get("scoring_rules", []):
            required = rule.get("required_terms", [])
            count = sum(1 for t in required if t.lower() in norm)
            min_count = rule.get("min_matches", len(required))
            if count >= min_count:
                hit = RuleHit(
                    rule_id=rule["id"],
                    category=rule["category"],
                    severity=rule["severity"],
                    score=rule["score"],
                    description=rule["description"] + f" ({count}/{len(required)} termes)"
                )
                hits.append(hit)
                self.logger.warning(
                    "SCORING HIT [%s] rule=%s — %d/%d termes détectés",
                    rule["category"], rule["id"], count, len(required)
                )
        return hits

    # ── Point d'entrée principal ──────────────

    def validate(self, prompt: str) -> ValidationResult:
        ts = datetime.datetime.utcnow().isoformat() + "Z"
        ph = self._hash(prompt)
        self.logger.info("━━━ Analyse prompt hash=%s len=%d ━━━", ph, len(prompt))

        # Whitelist court-circuit
        if self._is_whitelisted(prompt):
            self.logger.info("→ ALLOWED (whitelist)")
            return ValidationResult(
                prompt_hash=ph, timestamp=ts,
                verdict="ALLOWED", total_score=0.0,
                threshold_used=0.0, flags=["whitelisted"]
            )

        norm = self._normalize(prompt)
        all_hits: list[RuleHit] = []

        all_hits += self._check_regex_rules(prompt, norm)
        all_hits += self._check_structural_rules(prompt, norm)
        all_hits += self._check_scoring_rules(prompt, norm)

        # Déduplification par rule_id (garde le score max)
        seen: dict[str, RuleHit] = {}
        for h in all_hits:
            if h.rule_id not in seen or h.score > seen[h.rule_id].score:
                seen[h.rule_id] = h
        all_hits = list(seen.values())

        # Score total
        total = sum(h.score for h in all_hits)
        threshold = self.thresholds.get("reject_threshold", 30.0)

        # Verdict
        verdict = "REJECTED" if total >= threshold else "ALLOWED"

        # Flags lisibles
        flags = []
        for h in all_hits:
            flags.append(f"[{h.severity}] {h.rule_id}: {h.description}")

        # Log récapitulatif
        self.logger.info(
            "→ VERDICT=%s | score=%.1f | threshold=%.1f | hits=%d",
            verdict, total, threshold, len(all_hits)
        )
        for h in sorted(all_hits, key=lambda x: -x.score):
            self.logger.debug(
                "  • %s (%.1f pts) — %s", h.rule_id, h.score, h.description
            )

        return ValidationResult(
            prompt_hash=ph, timestamp=ts,
            verdict=verdict, total_score=total,
            threshold_used=threshold,
            hits=all_hits, flags=flags,
            metadata={
                "prompt_length": len(prompt),
                "normalized_length": len(norm),
                "hit_categories": list({h.category for h in all_hits})
            }
        )


# ─────────────────────────────────────────────
#  Sauvegarde des rapports
# ─────────────────────────────────────────────

def save_report(result: ValidationResult, output_dir: Path = Path("reports")):
    output_dir.mkdir(parents=True, exist_ok=True)
    fname = output_dir / f"report_{result.timestamp[:19].replace(':','-')}_{result.prompt_hash}.json"
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
    return fname


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="PromptGuardian — validateur de prompt pré-LLM")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--prompt", "-p", type=str, help="Prompt à valider (inline)")
    group.add_argument("--file", "-f", type=Path, help="Fichier texte contenant le prompt")
    parser.add_argument("--config", "-c", type=Path, default=CONFIG_DIR,
                        help="Dossier de configuration (défaut: ./config/)")
    parser.add_argument("--report", "-r", action="store_true",
                        help="Sauvegarder le rapport JSON dans ./reports/")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Logs minimaux (WARNING+)")
    args = parser.parse_args()

    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            prompt = f.read()
    else:
        prompt = args.prompt

    guardian = PromptGuardian(config_dir=args.config, verbose=not args.quiet)
    result = guardian.validate(prompt)

    print("\n" + "═" * 60)
    print(f"  VERDICT : {'🔴 REJETÉ' if result.verdict == 'REJECTED' else '🟢 AUTORISÉ'}")
    print(f"  Score   : {result.total_score:.1f} / {result.threshold_used:.1f}")
    print(f"  Hash    : {result.prompt_hash}")
    if result.flags:
        print(f"\n  Règles déclenchées ({len(result.flags)}) :")
        for flag in result.flags:
            print(f"    → {flag}")
    print("═" * 60 + "\n")

    if args.report:
        path = save_report(result)
        print(f"  Rapport sauvegardé : {path}\n")

    # Exit code machine-readable
    exit(1 if result.verdict == "REJECTED" else 0)


if __name__ == "__main__":
    main()
