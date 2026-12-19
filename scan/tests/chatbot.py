#!/usr/bin/env python3
"""Simple terminal chatbot (Gemini API).

Install:  pip install google-genai
Run:      python3 chatbot.py
"""

import os

from google import genai

API_KEY = os.environ["GEMINI_API_KEY"]
MODEL = "gemini-2.5-flash"


def main():
    client = genai.Client(api_key=API_KEY)
    chat = client.chats.create(model=MODEL)

    print("Chatbot ready. Type 'quit' to exit.\n")
    while True:
        try:
            user_input = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBye!")
            break

        if not user_input:
            continue
        if user_input.lower() in {"quit", "exit"}:
            print("Bye!")
            break

        try:
            response = chat.send_message(user_input)
            print(f"Bot: {response.text}\n")
        except Exception as e:
            print(f"[Error] {e}\n")


if __name__ == "__main__":
    main()
