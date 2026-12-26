"""Drives the /mcp endpoint with the official MCP client over real HTTP. Needs: pip install mcp"""
import asyncio, shutil, tempfile, threading, time

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from waitress import create_server

from app import keys, publisher
from app.main import create_app
from app.store import Store
from tests.test_app import Auth, FakeIntune, driver_zip


async def main(url, key):
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {key}"}) as http:
        async with streamable_http_client(url, http_client=http) as (read, write, _):
            async with ClientSession(read, write) as s:
                await s.initialize()
                print("tools:", [t.name for t in (await s.list_tools()).tools])
                made = await s.call_tool("create_printer", {"printer": {
                    "name": "Dock", "address": "dock.corp.example", "model": "Acme Label 100", "groups": ["G"]}})
                assert not made.isError, made.content
                pid = __import__("json").loads(made.content[0].text)["id"]
                pub = await s.call_tool("publish_printers", {"ids": [pid]})
                assert not pub.isError, pub.content
                for _ in range(100):
                    status = (await s.call_tool("publish_status", {})).content[0].text
                    if '"running": false' in status:
                        break
                    await asyncio.sleep(0.1)
                assert '"Done"' in status, status
                print("publish: Done")


d, intune = tempfile.mkdtemp(), FakeIntune()
app = create_app(d, Auth(), "k", secure_cookies=False, allow_api_publish=True,
                 graph_factory=lambda t: publisher.Graph(t, intune, sleep=lambda s: None))
store = Store(d)
store.add_driver("acme.zip", driver_zip())
server = create_server(app, host="127.0.0.1", port=0)
threading.Thread(target=server.run, daemon=True).start()
key = keys.create(store, "live", ["printers:read", "printers:write", "publish"], 1)
asyncio.run(main(f"http://127.0.0.1:{server.effective_port}/mcp", key))
shutil.rmtree(d)
