"""Pruebas de auditoría sin RPC, MongoDB ni claves del operador."""
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from solana.rpc.core import RPCException
from solders.hash import Hash
from solders.pubkey import Pubkey
from solders.rpc.errors import SendTransactionPreflightFailureMessage
from solders.rpc.responses import RpcSimulateTransactionResult
from solders.transaction_status import TransactionErrorFieldless

with patch.dict(os.environ, {
    "SOLANA_ENABLED": "false", "PYTHON_DOTENV_DISABLED": "1",
    "IPS_API_KEY": "test", "IPS_JWT_SECRET": "test", "IPS_DEPLOYMENT": "container",
}, clear=True):
    import main


class SolanaAuditTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.rpc = AsyncMock()
        self.payer = Mock()
        self.payer.pubkey.return_value = Pubkey.new_unique()
        self.alerts = AsyncMock()
        self.enterContext(patch.multiple(
            main, solana_client=self.rpc, payer=self.payer, SOLANA_ENABLED=True,
            HOST_AGENT_SOCKET="", _mongodb_ready=AsyncMock(return_value=True),
            alerts_collection=self.alerts,
        ))
        self.event = {
            "_id": main.ObjectId(), "attack_type": "PRUEBA", "attacker_ip": "192.0.2.1",
            "victim_ip": "192.0.2.2", "victim_port": 80, "confidence": 95,
            "action_taken": "DETECTED", "timestamp": "2026-12-20T18:27:17+00:00",
        }
        self.rpc.get_latest_blockhash.return_value.value.blockhash = Hash.default()
        self.enterContext(patch.object(main, "Transaction"))

    async def test_health_distinguishes_empty_wallet_and_rpc_failure(self):
        for amount in (0, 1000000000):
            with self.subTest(amount=amount):
                self.rpc.get_balance.return_value = SimpleNamespace(value=amount)
                health = await main.health()
                self.assertTrue(health["solana"])
                self.assertIs(health["solana_signer_has_balance"], amount > 0)
                self.rpc.get_balance.assert_awaited_with(self.payer.pubkey())
        self.rpc.get_balance.side_effect = TimeoutError()
        health = await main.health()
        self.assertFalse(health["solana"])
        self.assertIsNone(health["solana_signer_has_balance"])
        self.rpc.send_transaction.assert_not_awaited()

    async def test_disabled_audit_does_not_query_solana(self):
        with patch.multiple(main, SOLANA_ENABLED=False, solana_client=None, payer=None):
            health = await main.health()
        self.assertFalse(health["solana_enabled"])
        self.assertIsNone(health["solana_signer_has_balance"])

    async def test_missing_fee_payer_is_reported_without_repeated_sends(self):
        error = RpcSimulateTransactionResult(err=TransactionErrorFieldless.AccountNotFound)
        self.rpc.send_transaction.side_effect = RPCException(
            SendTransactionPreflightFailureMessage("preflight", error)
        )
        with redirect_stderr(StringIO()), redirect_stdout(StringIO()), patch.object(main.asyncio, "sleep"):
            await main.registrar_en_solana(self.event)
        self.rpc.send_transaction.assert_awaited_once()
        self.alerts.update_one.assert_awaited_once()
        query, update = self.alerts.update_one.await_args.args
        self.assertEqual(query, {"_id": self.event["_id"]})
        self.assertEqual(update["$set"]["blockchain_status"], "error")
        self.assertIn("AccountNotFound", update["$set"]["blockchain_error"])

    async def test_success_clears_the_previous_error_on_the_same_document(self):
        self.rpc.send_transaction.return_value = SimpleNamespace(value="firma-de-prueba")
        with patch.object(main, "_confirmar_firma", return_value=True), redirect_stdout(StringIO()):
            await main.registrar_en_solana(self.event)
        sent, confirmed = self.alerts.update_one.await_args_list
        self.assertEqual(sent.args[0], {"_id": self.event["_id"]})
        self.assertIn("blockchain_error", sent.args[1]["$unset"])
        self.assertEqual(sent.args[1]["$set"]["blockchain_signature"], "firma-de-prueba")
        self.assertEqual(confirmed.args[0], sent.args[0])
        self.assertEqual(confirmed.args[1]["$set"]["blockchain_status"], "confirmed")
        self.alerts.insert_one.assert_not_awaited()
