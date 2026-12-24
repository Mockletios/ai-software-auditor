import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

app = FastAPI()
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.get("/users")
def find_user(name: str):
    return db.execute(f"SELECT id, email FROM users WHERE name = '{name}'").fetchall()


@app.get("/ping")
def ping(host: str):
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.post("/cart")
async def load_cart(request: Request):
    return pickle.loads(await request.body())


@app.post("/config")
async def load_config(request: Request):
    return yaml.load(await request.body(), Loader=yaml.Loader)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


@app.get("/hello", response_class=HTMLResponse)
def hello(name: str):
    return "<h1>Hello " + name + "</h1>"


def total(prices):
    discount = 0.1
    return sum(prices) - undefined_discount
