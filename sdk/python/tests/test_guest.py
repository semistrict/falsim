import asyncio
import unittest
from unittest import mock

from falsim import guest


class GuestTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_control_uses_one_http_connection_without_retry(self) -> None:
        with (
            mock.patch("socket.socket", side_effect=AssertionError("unexpected transport probe")),
            mock.patch.object(
                asyncio, "open_connection", side_effect=ConnectionRefusedError
            ) as connect,
        ):
            with self.assertRaises(ConnectionRefusedError):
                await guest.sim.network.heal()
            connect.assert_awaited_once_with("falsim", 80)

    async def test_unsupported_scheme_never_connects(self) -> None:
        with mock.patch.object(asyncio, "open_connection") as connect:
            with self.assertRaisesRegex(guest.ClusterError, "http://falsim"):
                await guest.meta(base_url="vsock://2:80")
            connect.assert_not_called()

    async def test_cancelling_response_closes_stream(self) -> None:
        reader = asyncio.StreamReader()
        writer = mock.Mock(spec=asyncio.StreamWriter)
        with mock.patch.object(
            asyncio, "open_connection", return_value=(reader, writer)
        ):
            task = asyncio.create_task(guest.sim.call("status", timeout=None))
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
