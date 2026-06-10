"""
alerts.py
=========
Camada avançada obrigatória (equipe de 5):
Alertas em tempo real via Telegram Bot e Discord Webhook.

Eventos monitorados:
- LOGIN_SUCCESS   : acesso autenticado com sucesso
- LOGIN_FAILURE   : tentativa de acesso com senha errada
- BRUTE_FORCE     : conta bloqueada por múltiplas falhas
- CREDENTIAL_ADD  : nova credencial adicionada ao cofre
- CREDENTIAL_DEL  : credencial removida do cofre
"""

import os
import requests
from datetime import datetime


# ---------------------------------------------------------------------------
# Configuração (lidas de variáveis de ambiente / .env)
# ---------------------------------------------------------------------------

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID   = os.getenv("TELEGRAM_CHAT_ID",   "")
DISCORD_WEBHOOK    = os.getenv("DISCORD_WEBHOOK_URL", "")

ALERT_ENABLED = bool(TELEGRAM_BOT_TOKEN or DISCORD_WEBHOOK)


# ---------------------------------------------------------------------------
# Ícones por tipo de evento
# ---------------------------------------------------------------------------

EVENT_ICONS = {
    "LOGIN_SUCCESS":   "✅",
    "LOGIN_FAILURE":   "⚠️",
    "BRUTE_FORCE":     "🚨",
    "CREDENTIAL_ADD":  "🔐",
    "CREDENTIAL_DEL":  "🗑️",
    "VAULT_EXPORT":    "📤",
}


def _timestamp() -> str:
    return datetime.now().strftime("%d/%m/%Y %H:%M:%S")


def _build_message(event: str, detail: str = "") -> str:
    icon = EVENT_ICONS.get(event, "ℹ️")
    lines = [
        f"{icon} *Cofre de Senhas — Alerta de Segurança*",
        f"📅 `{_timestamp()}`",
        f"🔔 Evento: `{event}`",
    ]
    if detail:
        lines.append(f"📝 Detalhe: {detail}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Envio Telegram
# ---------------------------------------------------------------------------

def _send_telegram(message: str) -> bool:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return False
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        payload = {
            "chat_id": TELEGRAM_CHAT_ID,
            "text": message,
            "parse_mode": "Markdown",
        }
        r = requests.post(url, json=payload, timeout=5)
        return r.status_code == 200
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Envio Discord
# ---------------------------------------------------------------------------

def _send_discord(message: str, event: str) -> bool:
    if not DISCORD_WEBHOOK:
        return False
    try:
        color_map = {
            "LOGIN_SUCCESS":  0x2ECC71,   # verde
            "LOGIN_FAILURE":  0xE67E22,   # laranja
            "BRUTE_FORCE":    0xE74C3C,   # vermelho
            "CREDENTIAL_ADD": 0x3498DB,   # azul
            "CREDENTIAL_DEL": 0x95A5A6,   # cinza
        }
        color = color_map.get(event, 0x7F8C8D)
        payload = {
            "embeds": [{
                "title": f"{EVENT_ICONS.get(event, 'ℹ️')} {event}",
                "description": message.replace("*", "**").replace("`", "`"),
                "color": color,
                "footer": {"text": "Cofre de Senhas — Sistema de Alertas"},
                "timestamp": datetime.utcnow().isoformat(),
            }]
        }
        r = requests.post(DISCORD_WEBHOOK, json=payload, timeout=5)
        return r.status_code in (200, 204)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Interface pública
# ---------------------------------------------------------------------------

def send_alert(event: str, detail: str = "") -> dict:
    """
    Dispara alerta para todas as plataformas configuradas.
    Retorna dict com status de cada canal.
    """
    if not ALERT_ENABLED:
        return {"telegram": False, "discord": False, "enabled": False}

    message = _build_message(event, detail)
    return {
        "telegram": _send_telegram(message),
        "discord":  _send_discord(message, event),
        "enabled":  True,
    }
