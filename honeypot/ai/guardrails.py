"""Garde-fous (BF7) : filtre tout ce que le LLM dit AVANT l'attaquant.
- clean_input : coupe les commandes trop longues (limite le prompt injection)
- check_output : retire le Markdown, rejette les phrases qui trahissent l'IA,
  limite la taille. Retourne None si la réponse doit être refusée.
"""
# honeypot/ai/guardrails.py: filters everything the LLM says BEFORE the attacker sees it.
import re

MAX_CHARS = 600      # longer answers are cut
MAX_LINES = 15
MAX_CMD_LEN = 200    # longer attacker input is truncated before reaching the LLM

# Phrases that reveal an AI or break the role -> the answer is rejected.
BANNED = [
    "as an ai", "language model", "i cannot", "i can't", "i'm sorry", "sorry",
    "ollama", "openai", "honeypot", "assistant", "as a terminal",
    "en tant qu", "désolé", "je ne peux pas", "intelligence artificielle",
]

FENCE = re.compile(r"```[a-zA-Z]*\n?")


def clean_input(cmd: str) -> str:
    """Limit what the attacker can send to the model."""
    return cmd.strip()[:MAX_CMD_LEN]


def check_output(text: str):
    """Return the cleaned text, or None if the answer must be rejected."""
    text = FENCE.sub("", text).strip()
    low = text.lower()
    if any(word in low for word in BANNED):
        return None
    lines = text.splitlines()[:MAX_LINES]
    return "\n".join(lines)[:MAX_CHARS]
