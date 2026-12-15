"""Small client for the local Ollama chat API.

The model only generates terminal text. It is never given access to execute
commands on the host or to modify the honeypot's in-memory filesystem.
"""
import logging
import re

import requests

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are generating the output of a Linux bash terminal for a honeypot.
The current session details are supplied in the State section below. Treat that
state as authoritative: do not invent a different username, hostname, OS version,
working directory, kernel version, or files.

Rules:
- Reply only with raw terminal output; no explanations, Markdown, or code fences.
- Never say you are an AI, language model, assistant, or simulation.
- If the command normally produces no output, return an empty response.
- If the command is not available on the represented system, return:
  bash: COMMAND: command not found
  Replace COMMAND with the command name actually entered.
- Keep output short, plausible, and consistent with the supplied history/state.
- Do not claim that a command changed files or system state. The fake shell owns
  filesystem changes; you only generate text for commands it does not implement.
- Never provide instructions or explanations in response to a shell command.
"""


class OllamaClient:
    def __init__(self, model="phi3", url="http://127.0.0.1:11434", timeout=20):
        self.model = model
        self.url = str(url).rstrip("/")
        self.timeout = float(timeout)

    @staticmethod
    def _command_name(command):
        parts = str(command).strip().split(maxsplit=1)
        return parts[0] if parts else ""

    def respond(self, command, fs_state, history):
        command = str(command).strip()
        command_name = self._command_name(command)
        if not command:
            return ""

        messages = [{
            "role": "system",
            "content": SYSTEM_PROMPT + "\n\nCurrent session state:\n" + str(fs_state),
        }]
        for previous_command, previous_output in (history or [])[-8:]:
            messages.append({"role": "user", "content": str(previous_command)})
            messages.append({"role": "assistant", "content": str(previous_output)})
        messages.append({"role": "user", "content": command})

        try:
            response = requests.post(
                f"{self.url}/api/chat",
                timeout=self.timeout,
                json={
                    "model": self.model,
                    "messages": messages,
                    "stream": False,
                    "options": {"temperature": 0.2, "num_predict": 200},
                },
            )
            response.raise_for_status()
            payload = response.json()
            content = payload.get("message", {}).get("content")
            if not isinstance(content, str):
                raise ValueError("Ollama response does not contain message.content")
            return self._clean(content, command)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            logger.warning("Ollama request failed for command %r: %s", command, exc)
            return f"bash: {command_name}: command not found"
        except Exception:
            logger.exception("Unexpected error while processing Ollama command %r", command)
            return f"bash: {command_name}: command not found"

    def _clean(self, text, command):
        command_name = self._command_name(command)
        text = re.sub(r"```(?:[a-zA-Z0-9_-]+)?", "", text).strip()
        text = text[:2000]
        blocked_phrases = (
            "as an ai", "i cannot", "i can't", "language model",
            "i am an assistant", "i'm an assistant", "as a simulation",
        )
        if any(phrase in text.lower() for phrase in blocked_phrases):
            return f"bash: {command_name}: command not found"
        return text
