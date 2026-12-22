import express, { Request, Response } from "express";
import { sql } from "drizzle-orm";
import { NextRequest, NextResponse } from "next/server";
import { Pool } from "pg";
import { db } from "./db";
import { prisma } from "./prisma";

const app = express();
const pool = new Pool();
const COLUMNS = new Set(["name", "created"]);

app.get("/users", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "'"); // UNSAFE
  res.json(rows);
});

export const findOrder = async (req: Request, res: Response) => {
  const query = `SELECT * FROM orders WHERE ref = '${req.params.ref}'`;
  res.json(await db.query(query)); // UNSAFE
};

app.post("/login", async (req, res) => {
  const { email } = req.body;
  res.json(await pool.query({ text: `SELECT * FROM users WHERE email = '${email}'` })); // UNSAFE
});

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get("q");
  return NextResponse.json(await prisma.$queryRawUnsafe(`SELECT * FROM items WHERE title LIKE '%${q}%'`)); // UNSAFE
}

export async function PUT(request: Request, { params }: { params: { id: string } }) {
  await db.execute(sql.raw("UPDATE items SET seen = true WHERE id = " + params.id)); // UNSAFE
  return new NextResponse(null);
}

app.get("/safe/bound", async (req, res) => {
  res.json(await pool.query("SELECT * FROM users WHERE name = $1", [req.query.name])); // SAFE
});

app.get("/safe/object", async (req, res) => {
  res.json(await pool.query({ text: "SELECT * FROM users WHERE name = $1", values: [req.query.name] })); // SAFE
});

app.get("/safe/tagged", async (req, res) => {
  res.json(await prisma.$queryRaw`SELECT * FROM users WHERE name = ${req.query.name}`); // SAFE
});

app.get("/safe/drizzle", async (req, res) => {
  res.json(await db.execute(sql`SELECT * FROM users WHERE name = ${req.query.name}`)); // SAFE
});

app.get("/safe/order", async (req, res) => {
  const order = req.query.order as string;
  if (!COLUMNS.has(order)) {
    throw new Error("unknown column");
  }
  res.json(await pool.query(`SELECT * FROM users ORDER BY ${order}`)); // SAFE
});

app.get("/safe/number", async (req, res) => {
  res.json(await pool.query(`SELECT * FROM users LIMIT ${parseInt(req.query.limit as string, 10)}`)); // SAFE
});

class Reports {
  constructor(private pool: Pool) {}

  find = async (req: Request, res: Response) => {
    res.json(await this.pool.query("SELECT * FROM reports WHERE title = '" + req.query.title + "'")); // UNSAFE
  };
}

app.post("/safe/in", async (req, res) => {
  const { ids } = req.body;
  const marks = ids.map((_, i) => "$" + (i + 1)).join(",");
  res.json(await pool.query("SELECT * FROM users WHERE id IN (" + marks + ")", ids)); // SAFE
});
