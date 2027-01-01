import os, hashlib
from flask import request
def f():
    os.system("ping " + request.args.get("h"))
    hashlib.md5(b"x")
    eval(request.args["a"])
