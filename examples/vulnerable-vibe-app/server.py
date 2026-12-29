# Intentionally vulnerable Python/MCP sample for testing Guard the Vibe v2.
import os
import subprocess

import requests
from fastmcp import FastMCP

DEBUG = True
PRIVATE_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAfake"


def run_tool(cmd: str, url: str):
    subprocess.run(cmd, shell=True)
    return requests.get(url, verify=False)


mcp = FastMCP("demo-tools", host="0.0.0.0")
SECRET = os.getenv("JWT_SECRET", "dev-fallback")
