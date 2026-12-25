import subprocess
from pathlib import Path

from flask import Blueprint, abort, redirect, request
from werkzeug.utils import secure_filename

from shop.access import admin_only

FOLDER = Path("/srv/shop/pictures")
KINDS = {".png", ".jpg"}

routes = Blueprint("pictures", __name__)


@routes.post("/admin/pictures")
@admin_only
def upload():
    picture = request.files["picture"]
    name = secure_filename(picture.filename)
    if Path(name).suffix.lower() not in KINDS:
        abort(400)
    picture.save(FOLDER / name)
    subprocess.run(["convert", FOLDER / name, "-resize", "800x", FOLDER / f"small-{name}"], check=True)
    return redirect("/admin")
