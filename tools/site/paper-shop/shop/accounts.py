import random

from flask import Blueprint, g, redirect, render_template, request, session
from werkzeug.security import check_password_hash

from shop.db import one
from shop.mail import send

routes = Blueprint("accounts", __name__)


@routes.post("/login")
def login():
    customer = one(g.db, "SELECT id, password FROM customers WHERE mail = ?", request.form["mail"])
    if customer is None or not check_password_hash(customer["password"], request.form["password"]):
        return render_template("login.html", wrong=True), 403
    session.clear()
    session["customer"] = customer["id"]
    return redirect(request.args.get("next") or "/")


@routes.post("/forgot")
def forgot():
    mail = request.form["mail"]
    customer = one(g.db, "SELECT id FROM customers WHERE mail = ?", mail)
    if customer is not None:
        code = str(random.randint(100000, 999999))
        g.db.execute("INSERT INTO codes (customer, code) VALUES (?, ?)", (customer["id"], code))
        g.db.commit()
        send(mail, "Your code for a new password", f"Your code: {code}")
    # The same answer in both cases, so nobody learns who is a customer.
    return render_template("forgot.html", sent=True)
