import { exec, execFile, execSync, spawn } from "child_process";
import * as cp from "node:child_process";
import express, { Request, Response } from "express";
import { NextRequest } from "next/server";
import { promisify } from "util";

const app = express();
const execAsync = promisify(exec);
const TOOLS = ["df", "uptime"];

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, () => res.end()); // UNSAFE
});

export const lookup = async (req: Request, res: Response) => {
  const { name } = req.params;
  const out = await execAsync(`dig ${name}`); // UNSAFE
  res.send(out.stdout);
};

app.post("/convert", (req, res) => {
  const { body } = req;
  cp.execSync(`convert ${body.name} out.png`); // UNSAFE
  res.end();
});

export async function POST(request: NextRequest) {
  const data = await request.json();
  spawn("make " + data.target, { shell: true }); // UNSAFE
  return new Response(null);
}

export async function GET(request: Request, { params }: { params: Promise<{ dir: string }> }) {
  const { dir } = await params;
  spawn("sh", ["-c", "du -s " + dir]); // UNSAFE
  return new Response(null);
}

export async function DELETE(request: Request) {
  const { searchParams } = new URL(request.url);
  execSync("rm " + searchParams.get("file")); // UNSAFE
  return new Response(null);
}

app.get("/safe/list", (req, res) => {
  execFile("ping", ["-c", "1", String(req.query.host)], () => res.end()); // SAFE
});

app.get("/safe/spawn", (req, res) => {
  spawn("dig", [req.query.name as string]).stdout.pipe(res); // SAFE
});

app.get("/safe/noshell", (req, res) => {
  spawn("dig", [req.query.name as string], { shell: false }); // SAFE
  res.end();
});

app.get("/safe/allowed", (req, res) => {
  const tool = req.query.tool as string;
  if (!TOOLS.includes(tool)) {
    return res.sendStatus(400);
  }
  exec(tool + " -h", () => res.end()); // SAFE
});

app.get("/safe/number", (req, res) => {
  exec(`tail -n ${Number(req.query.lines)} app.log`, () => res.end()); // SAFE
});

app.get("/safe/regex", (req, res) => {
  const match = /^[a-z]+$/.exec(req.query.name as string); // SAFE
  res.json(match);
});
