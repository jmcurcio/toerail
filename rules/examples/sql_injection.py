import sqlite3
from typing import Annotated

from django.contrib.auth.models import User
from django.db import connection
from fastapi import Depends, FastAPI, HTTPException, Query
from flask import Flask, request
from psycopg import sql
from sqlalchemy import select, text
from sqlalchemy.orm import Session

app = Flask(__name__)
api = FastAPI()
COLUMNS = ("name", "created")


@app.route("/users")
def users():
    db = sqlite3.connect("app.db")
    name = request.args.get("name", "")
    return db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()  # UNSAFE


def orders(request):
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT * FROM orders WHERE ref = '{request.GET['ref']}'")  # UNSAFE
        return cursor.fetchall()


def people(request):
    return User.objects.raw("SELECT * FROM auth_user WHERE email = '%s'" % request.POST["email"])  # UNSAFE


@api.get("/items")
def items(q: str, db: Session = Depends(get_db)):
    return db.execute(text("SELECT * FROM items WHERE title LIKE '%" + q + "%'")).all()  # UNSAFE


@api.get("/sorted")
async def sorted_items(order: Annotated[str, Query()] = "name"):
    query = "SELECT * FROM items ORDER BY {}".format(order)
    return await pool.fetch(query)  # UNSAFE


@app.route("/safe/bound")
def safe_bound():
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],))  # SAFE
    return cur.fetchall()


def safe_django(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM orders WHERE ref = %s", [request.GET["ref"]])  # SAFE
    return User.objects.raw("SELECT * FROM auth_user WHERE email = %s", [request.GET["email"]])  # SAFE


@api.get("/safe/text")
def safe_text(q: str, db: Session = Depends(get_db)):
    return db.execute(text("SELECT * FROM items WHERE title = :q"), {"q": q}).all()  # SAFE


@api.get("/safe/orm")
def safe_orm(name: str, db: Session = Depends(get_db)):
    return db.execute(select(User).where(User.name == name).limit(10)).all()  # SAFE


@app.route("/safe/id")
def safe_id():
    user_id = int(request.args["id"])
    return cursor.execute("SELECT * FROM users WHERE id = %d" % user_id)  # SAFE


@api.get("/safe/order")
def safe_order(order: str):
    if order not in COLUMNS:
        raise HTTPException(400)
    return cursor.execute(f"SELECT * FROM items ORDER BY {order}")  # SAFE


@app.route("/safe/table")
def safe_table():
    query = sql.SQL("SELECT * FROM {}").format(sql.Identifier(request.args["table"]))
    return cursor.execute(query)  # SAFE


@api.post("/safe/job")
def safe_job(name: str):
    return executor.execute(name)  # SAFE


class Reports:
    def __init__(self, db):
        self.db = db

    def find(self):
        return self.db.execute("SELECT * FROM reports WHERE title = '" + request.args["title"] + "'")  # UNSAFE


@app.route("/safe/in")
def safe_in():
    ids = request.json["ids"]
    marks = ",".join("?" * len(ids))
    return cursor.execute(f"SELECT * FROM users WHERE id IN ({marks})", ids)  # SAFE


@app.route("/safe/lookup")
def safe_lookup():
    column = {"n": "name", "c": "created"}[request.args["sort"]]
    return cursor.execute(f"SELECT * FROM users ORDER BY {column}")  # SAFE


@app.route("/safe/rows")
def safe_rows():
    row = cursor.execute("SELECT team FROM users WHERE id = ?", (request.args["id"],)).fetchone()
    return cursor.execute(f"SELECT * FROM team_{row[0]}")  # SAFE
