from dataclasses import replace
import os
from smtplib import SMTPServerDisconnected
import tempfile
import unittest
from unittest.mock import ANY, call, patch

from notifications import SMTPSettings, build_security_email, load_smtp_settings, send_email


SMTP_SETTINGS = SMTPSettings(
    host="smtp.example.test",
    port=587,
    username="alertas",
    password="clave-de-prueba",
    sender_email="alertas@example.test",
    sender_name="CyberDefense AI",
    use_ssl=False,
    starttls=True,
    timeout=5.0,
    subject_prefix="[CyberDefense AI]",
)
RECIPIENTS = ["operador@example.test", "soporte@example.test"]


class EmailDeliveryTests(unittest.TestCase):
    def test_smtp_password_can_be_loaded_from_a_secret_file(self):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as secret:
            secret.write("gmail-app-password\n")
            secret.flush()
            with patch.dict(os.environ, {
                "SMTP_PASSWORD": "",
                "SMTP_PASSWORD_FILE": secret.name,
            }, clear=False):
                settings = load_smtp_settings()

        self.assertEqual(settings.password, "gmail-app-password")

    @patch("notifications.smtplib.SMTP", autospec=True)
    def test_sends_a_single_message_to_both_recipients_with_starttls(self, smtp):
        server = smtp.return_value
        server.send_message.return_value = {}

        accepted = send_email(SMTP_SETTINGS, RECIPIENTS, "Aviso", "Texto", "<p>HTML</p>")

        self.assertEqual(accepted, RECIPIENTS)
        smtp.assert_called_once_with(SMTP_SETTINGS.host, SMTP_SETTINGS.port, timeout=SMTP_SETTINGS.timeout)
        server.assert_has_calls([
            call.ehlo(),
            call.starttls(context=ANY),
            call.ehlo(),
            call.login(SMTP_SETTINGS.username, SMTP_SETTINGS.password),
            call.send_message(ANY, to_addrs=RECIPIENTS),
        ])
        server.send_message.assert_called_once()
        message = server.send_message.call_args.args[0]
        self.assertEqual([address.addr_spec for address in message["To"].addresses], RECIPIENTS)
        self.assertEqual(message["From"].addresses[0].addr_spec, SMTP_SETTINGS.sender_email)
        self.assertEqual(message["Subject"], "Aviso")
        self.assertEqual(message.get_body(preferencelist=("plain",)).get_content().strip(), "Texto")
        self.assertEqual(message.get_body(preferencelist=("html",)).get_content().strip(), "<p>HTML</p>")

    @patch("notifications.smtplib.SMTP", autospec=True)
    def test_partial_rejection_reports_only_the_accepted_recipient(self, smtp):
        server = smtp.return_value
        server.send_message.return_value = {RECIPIENTS[0]: (550, b"Recipient unavailable")}

        accepted = send_email(SMTP_SETTINGS, RECIPIENTS, "Aviso", "Texto", "<p>HTML</p>")

        self.assertEqual(accepted, [RECIPIENTS[1]])
        server.send_message.assert_called_once_with(ANY, to_addrs=RECIPIENTS)

    @patch("notifications.smtplib.SMTP_SSL", autospec=True)
    def test_implicit_tls_supports_one_recipient_and_keeps_acceptance_after_quit_error(self, smtp_ssl):
        settings = replace(SMTP_SETTINGS, port=465, use_ssl=True, starttls=False)
        server = smtp_ssl.return_value
        server.send_message.return_value = {}
        server.quit.side_effect = SMTPServerDisconnected("Connection closed by relay")

        accepted = send_email(settings, RECIPIENTS[0], "Aviso", "Texto", "<p>HTML</p>")

        self.assertEqual(accepted, [RECIPIENTS[0]])
        smtp_ssl.assert_called_once_with(settings.host, settings.port, timeout=settings.timeout, context=ANY)
        server.starttls.assert_not_called()
        server.login.assert_called_once_with(settings.username, settings.password)
        server.send_message.assert_called_once_with(ANY, to_addrs=[RECIPIENTS[0]])
        server.close.assert_called_once()


class EmailTemplateTests(unittest.TestCase):
    def test_includes_dynamic_host_network_and_event_id_in_both_parts(self):
        alert = {
            "_id": "66b39a7c9532a1f32b873c88",
            "attack_type": "ARP Spoofing",
            "confidence": 94,
            "attacker_ip": "192.0.2.10",
            "victim_ip": "192.168.20.35",
            "victim_port": 443,
            "action_taken": "DETECTED",
            "timestamp": "2026-12-15T19:00:00Z",
        }

        subject, plain, html = build_security_email(alert, victim_name="equipo-pruebas")

        self.assertIn("ARP Spoofing", subject)
        for body_type, body in (("plain", plain), ("html", html)):
            with self.subTest(body_type=body_type):
                self.assertIn("equipo-pruebas", body)
                self.assertIn("192.168.20.35", body)
                self.assertIn("192.168.20.0/24", body)
                self.assertIn("VLAN 20", body)
                self.assertIn(alert["_id"], body)

    def test_external_address_is_kept_without_guessing_its_subnet(self):
        alert = {"victim_ip": "198.51.100.5", "confidence": 80}

        _, plain, html = build_security_email(alert)

        for body_type, body in (("plain", plain), ("html", html)):
            with self.subTest(body_type=body_type):
                self.assertIn(alert["victim_ip"], body)
                self.assertIn("Fuera de las subredes configuradas o desconocida", body)
                self.assertNotIn("198.51.100.0/24", body)


if __name__ == "__main__":
    unittest.main()
