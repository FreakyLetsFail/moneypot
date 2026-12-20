"""One-time interactive bootstrap. No passwords in environment or argv."""

import getpass
import os
from pydantic import ValidationError
from .app import Login
from .db import initialize, connection, hasher


def main():
    os.umask(0o077)
    initialize()
    with connection() as db:
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            print("Benutzer vorhanden. Weitere Konten im Dashboard anlegen.")
            return
        name = input("Admin-Name [admin] ").strip() or "admin"
        password = getpass.getpass("Passwort (12–256 Zeichen) ")
        if password != getpass.getpass("Wiederholen "):
            raise SystemExit("Passwörter stimmen nicht überein.")
        try:
            Login(name=name, password=password)
        except ValidationError:
            raise SystemExit("Name (2–48 Zeichen) oder Passwort ungültig.")
        db.execute(
            "INSERT INTO users VALUES(?,?,'admin')", (name, hasher.hash(password))
        )


if __name__ == "__main__":
    main()
