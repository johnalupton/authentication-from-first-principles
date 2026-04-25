from argparse import ArgumentParser
from getpass import getpass
from typing import Any

from cookie_auth.helpers import hash_password
from cookie_auth.models import CookieUser
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    """
    Create a cookie-authenticated user.

    This command intentionally avoids Django's built-in user model and password
    handling so the learning implementation remains explicit.
    """

    help = "Create a CookieUser for the first-principles cookie authentication flow."

    def add_arguments(self, parser: ArgumentParser) -> None:
        """
        Add command-line arguments.

        :param parser: The argument parser supplied by Django.
        :type parser: ArgumentParser
        :returns: None.
        :rtype: None
        """
        parser.add_argument("--email", required=True)
        parser.add_argument("--display-name", required=True)

    def handle(self, *args: Any, **options: Any) -> None:
        """
        Create the cookie-authenticated user.

        :param *args: Positional command arguments.
        :type *args: Any
        :param **options: Parsed command options.
        :type **options: Any
        :returns: None.
        :rtype: None
        :raises CommandError: If the user already exists,
            the password confirmation fails, or the password is too short.
        """
        email = options["email"].lower()
        display_name = options["display_name"]

        if CookieUser.objects.filter(email=email).exists():
            raise CommandError(f"A CookieUser with email {email!r} already exists.")

        password = getpass("Password: ")
        password_confirmation = getpass("Password again: ")

        if password != password_confirmation:
            raise CommandError("Passwords do not match.")

        if len(password) < 12:
            raise CommandError("Password must be at least 12 characters long.")

        CookieUser.objects.create(
            email=email,
            display_name=display_name,
            password_hash=hash_password(password),
        )

        self.stdout.write(self.style.SUCCESS(f"Created CookieUser {email!r}."))
