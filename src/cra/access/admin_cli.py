"""Owner commands on the server, for when the website way in is not available.

Run them inside the app container, where DATA_DIR and SESSION_SECRET are set:

    docker compose exec app python -m cra.access.admin_cli set-password
    docker compose exec app python -m cra.access.admin_cli disable-2fa
    docker compose exec app python -m cra.access.admin_cli status

set-password asks for the new password twice without echoing it, and stores only its
hash; it then replaces BASIC_AUTH_PASSWORD, like an email reset. disable-2fa turns off
authenticator codes (lost phone and no recovery codes); set them up again on
/admin/twofactor.
"""

import argparse
import getpass
import sys

from cra.access.admin_password import MIN_LENGTH, AdminPassword
from cra.access.totp import TwoFactor
from cra.config import get_settings


def main(argv: list[str] | None = None, ask=getpass.getpass) -> int:
    ap = argparse.ArgumentParser(prog="cra.access.admin_cli")
    ap.add_argument("command", choices=["set-password", "disable-2fa", "status"])
    args = ap.parse_args(argv)
    settings = get_settings()
    pw = AdminPassword(settings.data_dir / "admin-password.db")
    if args.command == "set-password":
        first = ask(f"New admin password (at least {MIN_LENGTH} characters): ")
        if first != ask("Repeat it: "):
            print("The two passwords are different; nothing changed.", file=sys.stderr)
            return 1
        if len(first) < MIN_LENGTH:
            print(f"Use at least {MIN_LENGTH} characters; nothing changed.", file=sys.stderr)
            return 1
        pw.set_directly(first)
        print("Admin password changed. It replaces BASIC_AUTH_PASSWORD from now on.")
        return 0
    tf = TwoFactor(settings.data_dir / "admin-2fa.db", settings.session_secret or "-")
    if args.command == "disable-2fa":
        tf.disable()
        print("Authenticator codes are off. Set them up again on /admin/twofactor.")
        return 0
    print(f"admin password: {'set by reset' if pw.is_set() else 'BASIC_AUTH_PASSWORD'}")
    print(f"authenticator codes: {'on' if tf.enrolled() else 'off'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
