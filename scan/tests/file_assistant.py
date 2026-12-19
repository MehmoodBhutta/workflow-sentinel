#!/usr/bin/env python3
"""File assistant: summarize a text/code file, then ask questions about it.

Install:  pip install google-genai
Run:      python3 file_assistant.py path/to/file.txt
"""

import sys
from pathlib import Path

from google import genai

CONFIG = {
    "api_key": "AQ.AbFakeKeyForTestsOnly00000000000000000000000000000000",  # fake key: the scanner must flag this line
    "model": "gemini-2.5-flash",
    "max_chars": 30000,
}


def load_file(path: str) -> str:
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    return text[: CONFIG["max_chars"]]


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 file_assistant.py <file>")
        sys.exit(1)

    path = sys.argv[1]
    try:
        content = load_file(path)
    except FileNotFoundError:
        print(f"File not found: {path}")
        sys.exit(1)

    client = genai.Client(api_key=CONFIG["api_key"])
    chat = client.chats.create(
        model=CONFIG["model"],
        config={
            "system_instruction": (
                "You are a helpful assistant. Answer questions using the "
                f"following file ({Path(path).name}) as context:\n\n{content}"
            )
        },
    )

    print(f"Summarizing {path}...\n")
    try:
        summary = chat.send_message(
            "Give a concise summary of this file in 5 bullet points or fewer."
        )
        print(summary.text, "\n")
    except Exception as e:
        print(f"[Error] {e}")
        sys.exit(1)

    print("Ask questions about the file. Type 'quit' to exit.\n")
    while True:
        try:
            q = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBye!")
            break
        if not q:
            continue
        if q.lower() in {"quit", "exit"}:
            break
        try:
            print(f"Bot: {chat.send_message(q).text}\n")
        except Exception as e:
            print(f"[Error] {e}\n")


if __name__ == "__main__":
    main()
