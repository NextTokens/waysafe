"""Paper Shop: pens, paper and notebooks. Invented for the demo of WaySafe, with flaws on purpose."""

from flask import Flask, g, session

from shop import accounts, invoices, orders, pictures, search
from shop.db import connect

app = Flask(__name__)
app.config.from_prefixed_env()


@app.before_request
def load_customer():
    g.db = connect(app.config["DATABASE"])
    g.customer = session.get("customer")


for part in (accounts, invoices, orders, pictures, search):
    app.register_blueprint(part.routes)
