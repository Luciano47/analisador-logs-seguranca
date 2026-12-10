#!/usr/bin/env python3
"""
Passo 5 da trilha: alertas automáticos — do achado ao aviso, sem spam.

Os passos 1 a 4 detectam: quem ataca (regras, pandas, ML) e quando
(séries temporais). Este passo responde "E AGORA?": transforma os
achados em ALERTAS prontos para enviar (texto estilo WhatsApp/Telegram
ou JSON para webhook), com três cuidados que um sistema de verdade tem:

1. SEVERIDADE — nem todo achado é emergência. SQL injection e força
   bruta são CRÍTICO; scanner conhecido é ALTO; varredura de 404 é
   MÉDIO. Você só é acordado pelo que importa (--minimo critico).
2. AGRUPAMENTO + COOLDOWN — 14 tentativas de força bruta do mesmo IP
   viram UM alerta ("14 tentativas entre 03:00 e 03:13"), não 14
   mensagens. Se o mesmo IP repetir o ataque dentro do cooldown
   (padrão: 60 min), não gera alerta novo: é o mesmo incidente.
3. ESCALADA — se o mesmo IP aparece em 3+ tipos de ataque, o alerta
   sobe para CRÍTICO: não é ruído, é um atacante dedicado.

Uso:
    python3 alertas_automaticos.py                    # teste no log de exemplo
    python3 alertas_automaticos.py acesso.log
    python3 alertas_automaticos.py acesso.log --minimo critico
    python3 alertas_automaticos.py acesso.log --cooldown 120 --json alertas.json
    python3 alertas_automaticos.py acesso.log --texto alerta.txt

Código de saída: 0 = sem alertas, 1 = alertas gerados, 2 = erro.
Agende no cron e use a saída como gatilho: exit 1 -> envia o texto.

Sem dependências: só biblioteca padrão (Python 3.10+).
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

# Severidade base de cada tipo de achado (1=baixo ... 4=crítico).
SEVERIDADE = {
    "forca_bruta": 4,
    "sql_injection": 4,
    "xss": 3,
    "path_traversal": 3,
    "arquivo_sensivel": 3,
    "scanner_conhecido": 2,
    "varredura_404": 2,
}
NOME_SEVERIDADE = {1: "BAIXO", 2: "MÉDIO", 3: "ALTO", 4: "CRÍTICO"}
ICONE = {2: "🟡", 3: "🟠", 4: "🔴"}
ROTULO = {
    "forca_bruta": "Força bruta em login",
    "sql_injection": "SQL Injection",
    "xss": "XSS",
    "path_traversal": "Path traversal",
    "arquivo_sensivel": "Busca por arquivo sensível",
    "scanner_conhecido": "Scanner conhecido",
    "varredura_404": "Varredura de páginas (404)",
}

PADROES_URL = [
    ("sql_injection", re.compile(r"union\s+select|or\s+1\s*=\s*1|'\s*--|sleep\s*\(|drop\s+table", re.I)),
    ("xss", re.compile(r"<script|onerror\s*=|javascript:", re.I)),
    ("path_traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I)),
    ("arquivo_sensivel", re.compile(r"/\.env|/\.git/|/\.aws/|backup\.zip|config\.php\.bak", re.I)),
]
SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster", re.I)
LINHA_LOG = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<quando>[^\]]+)\] "(?P<metodo>\S+) (?P<url>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)
FORMATO_DATA = "%d/%b/%Y:%H:%M:%S %z"


def ler_log(caminho: Path) -> list[dict]:
    registros = []
    for linha in caminho.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = LINHA_LOG.match(linha)
        if not m:
            continue
        r = m.groupdict()
        try:
            r["momento"] = datetime.strptime(r["quando"], FORMATO_DATA)
        except ValueError:
            continue
        r["status"] = int(r["status"])
        r["url_decodificada"] = unquote(r["url"])
        registros.append(r)
    return registros


def detectar(registros: list[dict]) -> list[dict]:
    """Achados brutos: um por evento (o agrupamento vem depois)."""
    achados = []
    falhas_login: dict[str, list[datetime]] = defaultdict(list)
    erros_404: dict[str, list[datetime]] = defaultdict(list)

    for r in registros:
        url = r["url_decodificada"]
        for tipo, padrao in PADROES_URL:
            if padrao.search(url):
                achados.append({"tipo": tipo, "ip": r["ip"], "momento": r["momento"], "detalhe": r["url"]})
        if SCANNERS.search(r["ua"]):
            achados.append({"tipo": "scanner_conhecido", "ip": r["ip"], "momento": r["momento"], "detalhe": r["ua"]})
        if "login" in url.lower() and r["status"] in (401, 403):
            falhas_login[r["ip"]].append(r["momento"])
        if r["status"] == 404:
            erros_404[r["ip"]].append(r["momento"])

    # Força bruta e varredura só viram achado ao passar do limiar:
    # 2 senhas erradas é gente esquecida; 5+ em 10 min é ataque.
    for ip, momentos in falhas_login.items():
        momentos.sort()
        for i, inicio in enumerate(momentos):
            janela = [m for m in momentos[i:] if m - inicio <= timedelta(minutes=10)]
            if len(janela) >= 5:
                achados.append({"tipo": "forca_bruta", "ip": ip, "momento": inicio,
                                "detalhe": f"{len(momentos)} falhas de login", "quantidade": len(momentos)})
                break
    for ip, momentos in erros_404.items():
        if len(momentos) >= 10:
            achados.append({"tipo": "varredura_404", "ip": ip, "momento": min(momentos),
                            "detalhe": f"{len(momentos)} erros 404", "quantidade": len(momentos)})
    return achados


def agrupar_em_alertas(achados: list[dict], cooldown_min: int) -> list[dict]:
    """Um alerta por (IP, tipo) por janela de cooldown — sem spam."""
    grupos: dict[tuple, list[dict]] = defaultdict(list)
    for a in achados:
        grupos[(a["ip"], a["tipo"])].append(a)

    tipos_por_ip: dict[str, set] = defaultdict(set)
    for ip, tipo in grupos:
        tipos_por_ip[ip].add(tipo)

    alertas = []
    for (ip, tipo), eventos in grupos.items():
        eventos.sort(key=lambda e: e["momento"])
        # Cooldown: eventos dentro da janela do primeiro entram no
        # mesmo alerta; só um evento DEPOIS do cooldown abre outro.
        janelas: list[list[dict]] = [[eventos[0]]]
        for e in eventos[1:]:
            if e["momento"] - janelas[-1][0]["momento"] <= timedelta(minutes=cooldown_min):
                janelas[-1].append(e)
            else:
                janelas.append([e])
        for janela in janelas:
            severidade = SEVERIDADE[tipo]
            # Escalada: IP com 3+ tipos de ataque é atacante dedicado.
            if len(tipos_por_ip[ip]) >= 3:
                severidade = 4
            alertas.append({
                "ip": ip,
                "tipo": tipo,
                "rotulo": ROTULO[tipo],
                "severidade": NOME_SEVERIDADE[severidade],
                "nivel": severidade,
                "eventos": sum(e.get("quantidade", 1) for e in janela),
                "inicio": janela[0]["momento"].isoformat(),
                "fim": janela[-1]["momento"].isoformat(),
                "detalhe": janela[0]["detalhe"],
                "tipos_do_ip": sorted(tipos_por_ip[ip]),
            })
    return sorted(alertas, key=lambda a: (-a["nivel"], a["inicio"]))


def formatar_texto(alertas: list[dict]) -> str:
    """Texto pronto para colar/enviar no WhatsApp ou Telegram."""
    if not alertas:
        return "✅ Sem alertas de segurança no período analisado."
    linhas = [f"🚨 *{len(alertas)} alerta(s) de segurança*", ""]
    for a in alertas:
        inicio = datetime.fromisoformat(a["inicio"]).strftime("%d/%m %H:%M")
        fim = datetime.fromisoformat(a["fim"]).strftime("%H:%M")
        periodo = inicio if inicio[-5:] == fim else f"{inicio}–{fim}"
        linhas.append(f"{ICONE.get(a['nivel'], '⚪')} *{a['severidade']}* — {a['rotulo']}")
        linhas.append(f"   IP {a['ip']} · {a['eventos']} evento(s) · {periodo}")
        linhas.append(f"   Exemplo: {a['detalhe'][:80]}")
    return "\n".join(linhas)


def main() -> int:
    parser = argparse.ArgumentParser(description="Passo 5: alertas automáticos de segurança")
    parser.add_argument("log", nargs="?", default=str(Path(__file__).with_name("exemplo-acesso.log")))
    parser.add_argument("--minimo", choices=["medio", "alto", "critico"], default="medio",
                        help="severidade mínima para alertar (padrão: medio)")
    parser.add_argument("--cooldown", type=int, default=60,
                        help="minutos sem repetir alerta do mesmo IP+tipo (padrão: 60)")
    parser.add_argument("--json", help="salvar alertas em JSON (webhook/automação)")
    parser.add_argument("--texto", help="salvar o texto do alerta em arquivo")
    args = parser.parse_args()

    caminho = Path(args.log)
    if not caminho.exists():
        print(f"Erro: log não encontrado: {caminho}", file=sys.stderr)
        return 2

    nivel_minimo = {"medio": 2, "alto": 3, "critico": 4}[args.minimo]
    registros = ler_log(caminho)
    alertas = [a for a in agrupar_em_alertas(detectar(registros), args.cooldown)
               if a["nivel"] >= nivel_minimo]

    texto = formatar_texto(alertas)
    print(texto)
    print(f"\n({len(registros)} requisições analisadas · cooldown {args.cooldown} min · mínimo {args.minimo})")
    if args.json:
        Path(args.json).write_text(json.dumps(alertas, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON salvo em {args.json}")
    if args.texto:
        Path(args.texto).write_text(texto + "\n", encoding="utf-8")
        print(f"Texto salvo em {args.texto}")
    return 1 if alertas else 0


if __name__ == "__main__":
    sys.exit(main())
