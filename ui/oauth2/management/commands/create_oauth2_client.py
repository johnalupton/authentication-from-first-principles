# oauth2/management/commands/create_oauth2_client.py

import logging

from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import IntegrityError, transaction
from oauth2.crypto import generate_client_id, generate_client_secret, hash_client_secret
from oauth2.models import OAuth2Client

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """
    Create a registered OAuth2 client application.

    .. attribute:: help
       :type: str

       Short description displayed by Django's management command help output.
    """

    help = "Create a registered OAuth2 client application."

    def add_arguments(self, parser: CommandParser) -> None:
        """
        Add command-line arguments for OAuth2 client creation.

        :param parser: The Django command argument parser.
        :type parser: CommandParser
        :returns: None.
        :rtype: None
        """

        parser.add_argument(
            "--name",
            required=True,
            help="Human-readable client application name.",
        )
        parser.add_argument(
            "--redirect-uri",
            required=True,
            help="Exact OAuth2 callback URI for this client.",
        )

    def handle(self, *args: object, **options: object) -> None:
        """
        Create the OAuth2 client and log its generated credentials.

        The raw client secret is logged once. Only its hash is stored in the
        database.

        :param *args: Positional command arguments supplied by Django.
        :type *args: object
        :param **options: Parsed command options supplied by Django.
        :type **options: object
        :returns: None.
        :rtype: None
        :raises CommandError: If the OAuth2 client cannot be created.
        """

        name = str(options["name"])
        redirect_uri = str(options["redirect_uri"])

        client_id = generate_client_id()
        client_secret = generate_client_secret()
        client_secret_hash = hash_client_secret(client_secret=client_secret)

        try:
            with transaction.atomic():
                client = OAuth2Client.objects.create(
                    name=name,
                    client_id=client_id,
                    client_secret_hash=client_secret_hash,
                    redirect_uri=redirect_uri,
                )
        except IntegrityError as exc:
            logger.exception(
                "Could not create OAuth2 client because a generated value " "collided with an existing row."
            )
            raise CommandError("Could not create OAuth2 client. Re-run the command.") from exc

        logger.info("OAuth2 client created.")
        logger.info("Database ID: %s", client.pk)
        logger.info("Name: %s", client.name)
        logger.info("Client ID: %s", client.client_id)
        logger.warning("Writing client secret to stdout")
        self.stdout.write(self.style.WARNING(f"Client secret: {client_secret}"))
        logger.info("Redirect URI: %s", client.redirect_uri)
        logger.warning("Store the client secret now. It is not stored in raw form and " "cannot be shown again.")
