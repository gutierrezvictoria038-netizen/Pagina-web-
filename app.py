"""
CyberDelete — Servidor Flask
Servidor para el sitio web interactivo de tutoriales de seguridad de datos.
"""

import os
import json
import logging
import functools
from pathlib import Path
from flask import (
    Flask, jsonify, request, abort,
    render_template, session, redirect, url_for, flash,
)
from werkzeug.security import generate_password_hash, check_password_hash
from logs import init_log, registrar_visita


# ─────────────────────────────────────────────
#  Configuración base
# ─────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent
USERS_FILE = BASE_DIR / "usuarios.json"   # ← aquí se guardan los usuarios

app = Flask(__name__, static_folder=str(BASE_DIR))
app.config["DEBUG"]      = True
app.config["SECRET_KEY"] = "cyberdel-2026-seguridad"  # fijo para que la sesión no expire al reiniciar

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
#  Helpers de usuarios (JSON)
# ─────────────────────────────────────────────
def cargar_usuarios() -> dict:
    """Lee usuarios.json y devuelve el diccionario {username: password_hash}."""
    if not USERS_FILE.exists():
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def guardar_usuarios(usuarios: dict) -> None:
    """Guarda el diccionario de usuarios en usuarios.json."""
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(usuarios, f, indent=2, ensure_ascii=False)


# ─────────────────────────────────────────────
#  Decorador: requiere login
# ─────────────────────────────────────────────
def login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if "usuario" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


# ─────────────────────────────────────────────
#  Rutas de autenticación
# ─────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if "usuario" in session:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        usuarios = cargar_usuarios()

        if username not in usuarios:
            error = "Usuario no encontrado."
        elif not check_password_hash(usuarios[username], password):
            error = "Contraseña incorrecta."
        else:
            session["usuario"] = username
            logger.info("Login exitoso: %s", username)
            return redirect(url_for("index"))

    return render_template("usuarios.html", modo="login", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if "usuario" in session:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        usuarios = cargar_usuarios()

        if not username or not password:
            error = "Usuario y contraseña son obligatorios."
        elif len(username) < 3:
            error = "El usuario debe tener al menos 3 caracteres."
        elif len(password) < 6:
            error = "La contraseña debe tener al menos 6 caracteres."
        elif password != password2:
            error = "Las contraseñas no coinciden."
        elif username in usuarios:
            error = "Ese nombre de usuario ya existe."
        else:
            usuarios[username] = generate_password_hash(password)
            guardar_usuarios(usuarios)
            session["usuario"] = username
            logger.info("Registro exitoso: %s", username)
            return redirect(url_for("index"))

    return render_template("usuarios.html", modo="register", error=error)


@app.route("/logout")
def logout():
    usuario = session.pop("usuario", None)
    if usuario:
        logger.info("Logout: %s", usuario)
    return redirect(url_for("login"))


# ─────────────────────────────────────────────
#  Ruta principal (protegida)
# ─────────────────────────────────────────────
@app.route("/")
@login_required
def index():
    registrar_visita()
    return render_template("index.html")


# ─────────────────────────────────────────────
#  API de contenido (JSON)
# ─────────────────────────────────────────────
MODULES = {
    "3.1": {
        "id": "s31",
        "title": "Seguridad en la Gestión de Datos",
        "icon": "shield-lock",
        "color": "#b5c9b7",
        "description": (
            "Abarca políticas, controles técnicos y procedimientos que garantizan "
            "que solo personas autorizadas accedan, modifiquen o eliminen información sensible."
        ),
        "topics": ["CIA Triad", "Principio de mínimo privilegio", "Clasificación de datos"],
        "images": {
            "img_ciclo_dato": "",
            "img_cia_triad":  "",
        },
        "subtopics": {
            "3.1.1": {
                "id": "s311",
                "title": "Políticas de acceso y auditoría",
                "icon": "person-lock",
                "steps": [
                    "Control de acceso (DAC, MAC, RBAC, ABAC)",
                    "Auditoría con auditd en Linux",
                    "Auditoría en Windows con PowerShell",
                    "Buenas prácticas",
                ],
                "images": { "img_rbac": "" },
            }
        },
    },
    "3.2": {
        "id": "s32",
        "title": "Técnicas de Borrado y Destrucción de Datos",
        "icon": "trash3",
        "color": "#e8c9c1",
        "description": (
            "Garantiza que los datos eliminados sean irrecuperables mediante "
            "sobreescritura segura, comandos ATA y métodos de destrucción física."
        ),
        "topics": ["Sobreescritura segura", "Comandos ATA Secure Erase", "Estándares DoD/NIST"],
        "images": {
            "img_ssd_vs_hdd":  "",
            "img_gutmann":     "",
            "img_destruccion": "",
        },
        "subtopics": {
            "3.2.1": {
                "id": "s321",
                "title": "Borrado seguro y destrucción física",
                "icon": "hdd",
                "steps": [
                    "Borrado en Linux (shred, wipe, srm)",
                    "Borrado en Windows (SDelete, cipher)",
                    "SSD y Flash (hdparm, nvme)",
                    "Destrucción física (trituración, degaussing)",
                    "Estándares reconocidos",
                ],
                "images": { "img_din66399": "" },
            },
            "3.2.2": {
                "id": "s322",
                "title": "Remanencia de memoria y riesgos asociados",
                "icon": "memory",
                "steps": [
                    "Tipos de remanencia (magnética, flash, RAM, swap)",
                    "Cold Boot Attack — metodología",
                    "Mitigaciones y contramedidas",
                ],
                "images": { "img_cold_boot": "" },
            },
        },
    },
    "3.3": {
        "id": "s33",
        "title": "Técnicas de Prevención de Filtración de Datos",
        "icon": "funnel",
        "color": "#b9d4e8",
        "description": (
            "DLP (Data Loss Prevention) protege contra la exfiltración accidental "
            "o maliciosa de información sensible a través de controles técnicos y organizativos."
        ),
        "topics": [
            "Clasificación y etiquetado de datos",
            "Cifrado en tránsito y reposo",
            "Control de dispositivos",
            "Monitoreo de red",
        ],
        "images": {
            "img_dlp_arch":      "",
            "img_clasificacion": "",
        },
        "subtopics": {},
    },
    "3.4": {
        "id": "s34",
        "title": "Privacidad de Datos",
        "icon": "eye-slash",
        "color": "#ccc3e0",
        "description": (
            "Aborda el derecho de las personas a controlar su información personal (PII) "
            "y el cumplimiento de marcos regulatorios como GDPR, LFPDPPP y CCPA."
        ),
        "topics": [
            "Marco legal (GDPR, LFPDPPP, CCPA)",
            "Anonimización y pseudonimización",
            "Privacy by Design",
            "Privacidad diferencial",
        ],
        "images": {
            "img_anonimizacion":  "",
            "img_privacy_design": "",
        },
        "subtopics": {},
    },
}


@app.route("/api/modules")
@login_required
def api_modules():
    summary = []
    for key, mod in MODULES.items():
        summary.append({
            "key": key, "id": mod["id"], "title": mod["title"],
            "icon": mod["icon"], "color": mod["color"],
            "topics_count": len(mod["topics"]),
            "subtopics_count": len(mod["subtopics"]),
        })
    return jsonify({"modules": summary, "total": len(summary)})


@app.route("/api/modules/<module_key>")
@login_required
def api_module_detail(module_key: str):
    module = MODULES.get(module_key)
    if not module:
        abort(404, f"Módulo '{module_key}' no encontrado.")
    return jsonify(module)


@app.route("/api/modules/<module_key>/subtopics/<subtopic_key>")
@login_required
def api_subtopic(module_key: str, subtopic_key: str):
    module = MODULES.get(module_key)
    if not module:
        abort(404, f"Módulo '{module_key}' no encontrado.")
    subtopic = module["subtopics"].get(subtopic_key)
    if not subtopic:
        abort(404, f"Subtema '{subtopic_key}' no encontrado.")
    return jsonify(subtopic)


@app.route("/api/search")
@login_required
def api_search():
    query = request.args.get("q", "").strip().lower()
    if not query:
        return jsonify({"error": "Parámetro 'q' requerido.", "results": []})
    results = []
    for key, mod in MODULES.items():
        if (query in mod["title"].lower() or
            any(query in t.lower() for t in mod["topics"]) or
            query in mod["description"].lower()):
            results.append({"module_key": key, "title": mod["title"],
                            "url": f"/#{mod['id']}", "match_type": "módulo"})
        for sk, sub in mod["subtopics"].items():
            if query in sub["title"].lower() or any(
                query in s.lower() for s in sub.get("steps", [])):
                results.append({"module_key": sk, "title": sub["title"],
                                "url": f"/#{sub['id']}", "match_type": "subtema"})
    return jsonify({"query": query, "results": results, "count": len(results)})


# ─────────────────────────────────────────────
#  Log de visitas (solo admin)
# ─────────────────────────────────────────────
@app.route("/admin/log")
@login_required
def admin_log():
    return render_template("admin_log.html")


@app.route("/api/log")
@login_required
def api_log():
    import csv
    LOG_FILE = BASE_DIR / "visitas.csv"
    if not LOG_FILE.exists():
        return jsonify({"visitas": [], "total": 0, "ips_unicas": 0, "top_ips": []})
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        reader = list(csv.DictReader(f))
    ips = [r["ip"] for r in reader]
    ip_counts = {}
    for ip in ips:
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    return jsonify({
        "total": len(reader),
        "ips_unicas": len(set(ips)),
        "top_ips": sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "visitas": reader,
    })


# ─────────────────────────────────────────────
#  Manejo de errores
# ─────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "No encontrado", "message": str(e)}), 404

@app.errorhandler(500)
def server_error(e):
    logger.error("Error interno: %s", e)
    return jsonify({"error": "Error interno del servidor", "message": str(e)}), 500


# ─────────────────────────────────────────────
#  Punto de entrada
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_log()
    print("\n" + "=" * 52)
    print(" CiberDelate — Servidor de Tutoriales")
    print("=" * 52)
    print(f"  URL local:  http://127.0.0.1:5000")
    print(f"  Admin logs: http://127.0.0.1:5000/admin/log")
    print("=" * 52 + "\n")

    app.run(host="0.0.0.0", port=5000,
            debug=app.config["DEBUG"], use_reloader=True)
