# oidc/management/commands/create_oidc_client.py

import logging

from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import IntegrityError, transaction
from oidc.crypto import generate_client_id, generate_client_secret, hash_client_secret
from oidc.models import OIDCClient

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """
    Create a registered OpenID Connect client application.

    .. attribute:: help
       :type: str

       Short description displayed by Django's management command help output.
    """

    help = "Create a registered OpenID Connect client application."

    def add_arguments(self, parser: CommandParser) -> None:
        """
        Add command-line arguments for OIDC client creation.

        :param parser: The Django command argument parser.
        :type parser: CommandParser
        :returns: None.
        :rtype: None
        """

        parser.add_argument(
            "--name",
            required=True,
            help="Human-readable OIDC client application name.",
        )
        parser.add_argument(
            "--redirect-uri",
            required=True,
            help="Exact OIDC callback URI for this client.",
        )

    def handle(self, *args: object, **options: object) -> None:
        """
        Create the OIDC client and print its generated secret once.

        The raw client secret is printed once. Only its hash is stored in the
        database.

        :param *args: Positional command arguments supplied by Django.
        :type *args: object
        :param **options: Parsed command options supplied by Django.
        :type **options: object
        :returns: None.
        :rtype: None
        :raises CommandError: If the OIDC client cannot be created.
        """

        name = str(options["name"])
        redirect_uri = str(options["redirect_uri"])

        client_id = generate_client_id()
        client_secret = generate_client_secret()
        client_secret_hash = hash_client_secret(client_secret=client_secret)

        try:
            with transaction.atomic():
                client = OIDCClient.objects.create(
                    name=name,
                    client_id=client_id,
                    client_secret_hash=client_secret_hash,
                    redirect_uri=redirect_uri,
                )
        except IntegrityError as exc:
            logger.exception("Could not create OIDC client because a generated value " "collided with an existing row.")
            raise CommandError("Could not create OIDC client. Re-run the command.") from exc

        logger.info("OIDC client created.")
        logger.info("Database ID: %s", client.pk)
        logger.info("Name: %s", client.name)
        logger.info("Client ID: %s", client.client_id)
        self.stdout.write(self.style.WARNING(f"Client secret: {client_secret}"))
        logger.info("Redirect URI: %s", client.redirect_uri)
        logger.warning("Store the client secret now. It is not stored in raw form and " "cannot be shown again.")
