import asyncio
import os
import shlex
import subprocess

from django.views import View
from fastapi import FastAPI, Request
from flask import Flask, abort, request

app = Flask(__name__)
api = FastAPI()
TOOLS = {"df", "uptime"}


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # UNSAFE


@app.route("/lookup/<name>")
def lookup(name):
    return subprocess.check_output(f"dig {name}", shell=True)  # UNSAFE


def convert(request):
    name = request.POST["name"]
    subprocess.run("convert %s out.png" % name, shell=True, check=True)  # UNSAFE


class Export(View):
    def get(self, request):
        return os.popen("tar cf - {}".format(self.request.GET["dir"])).read()  # UNSAFE


@api.get("/logs")
async def logs(service: str, lines: int = 10):
    proc = await asyncio.create_subprocess_shell(f"journalctl -u {service}")  # UNSAFE
    return await proc.wait()


@api.post("/build")
async def build(request: Request):
    body = await request.json()
    subprocess.Popen(["bash", "-c", "make " + body["target"]])  # UNSAFE


@app.route("/safe/list")
def safe_list():
    subprocess.run(["ping", "-c", "1", request.args["host"]], check=True)  # SAFE


@app.route("/safe/quote")
def safe_quote():
    os.system("ping -c 1 " + shlex.quote(request.args["host"]))  # SAFE


@app.route("/safe/allowed")
def safe_allowed():
    tool = request.args["tool"]
    if tool not in TOOLS:
        abort(400)
    os.system(tool + " -h")  # SAFE


@app.route("/safe/constant")
def safe_constant():
    subprocess.run("df -h | sort", shell=True, check=True)  # SAFE


@app.route("/safe/<int:pid>")
def safe_typed(pid):
    os.system(f"ps -p {pid}")  # SAFE


@api.get("/safe/lines")
async def safe_number(lines: int):
    os.system(f"tail -n {lines} app.log")  # SAFE
