import csv
from datetime import datetime
from pathlib import Path
from flask import request

LOG_FILE = Path(__file__).parent / "visitas.csv"

def init_log():
    if not LOG_FILE.exists():
        with open(LOG_FILE, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(["fecha", "hora", "ip", "pagina", "metodo", "navegador"])

def registrar_visita():
    ahora = datetime.now()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    ip = ip.split(",")[0].strip()
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([
            ahora.strftime("%Y-%m-%d"),
            ahora.strftime("%H:%M:%S"),
            ip,
            request.path,
            request.method,
            request.user_agent.string[:120],
        ])
