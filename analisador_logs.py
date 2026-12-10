#!/usr/bin/env python3
"""
Analisador de Logs de Segurança — segurança de dados + ciência de dados.

Lê logs de acesso no formato combinado do Apache/Nginx e procura padrões
de ataque: força bruta em login, SQL Injection, XSS, path traversal,
varredura de páginas (muitos 404) e scanners conhecidos.

Uso:
    python3 analisador_logs.py acesso.log
    python3 analisador_logs.py acesso.log --json relatorio.json
    python3 analisador_logs.py --exemplo          # gera e analisa um log de exemplo

Sem dependências externas: só a biblioteca padrão do Python.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

# 203.0.113.10 - - [10/Dec/2026:09:15:01 -0300] "GET /index.php HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
LINHA_LOG = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<data>[^\]]+)\] '
    r'"(?P<metodo>[A-Z]+) (?P<caminho>[^"]*?) HTTP/[^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "[^"]*" "(?P<agente>[^"]*)"'
)

PADROES_ATAQUE = [
    ("SQL Injection", re.compile(
        r"(\bunion\b.+\bselect\b|\bor\b\s+1\s*=\s*1|\bdrop\b\s+\btable\b|"
        r"'\s*--|\bsleep\s*\(|\binformation_schema\b)", re.I)),
    ("XSS", re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|alert\s*\()", re.I)),
    ("Path Traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.I)),
    ("Execução de comando", re.compile(r"(;\s*(cat|ls|id|whoami|wget|curl)\b|\$\(|`[^`]+`)", re.I)),
    ("Arquivo sensível", re.compile(r"(\.env\b|wp-config\.php|config\.php\.bak|\.git/)", re.I)),
]

SCANNERS = ("sqlmap", "nikto", "nmap", "masscan", "hydra", "dirbuster", "gobuster", "wpscan")

LIMITE_FORCA_BRUTA = 5    # tentativas de login com falha do mesmo IP
LIMITE_VARREDURA = 10     # respostas 404 do mesmo IP


@dataclass
class Registro:
    ip: str
    momento: datetime | None
    metodo: str
    caminho: str
    status: int
    agente: str


@dataclass
class Achado:
    tipo: str
    ip: str
    detalhe: str
    exemplos: list[str] = field(default_factory=list)


def ler_log(texto: str) -> tuple[list[Registro], int]:
    registros, ignoradas = [], 0
    for linha in texto.splitlines():
        if not linha.strip():
            continue
        m = LINHA_LOG.match(linha.strip())
        if not m:
            ignoradas += 1
            continue
        try:
            momento = datetime.strptime(m["data"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            momento = None
        registros.append(Registro(
            ip=m["ip"], momento=momento, metodo=m["metodo"],
            caminho=m["caminho"], status=int(m["status"]), agente=m["agente"],
        ))
    return registros, ignoradas


def analisar(registros: list[Registro]) -> list[Achado]:
    achados: list[Achado] = []

    # 1) Padrões de ataque no caminho da requisição (decodifica %XX antes)
    por_padrao: dict[tuple[str, str], Achado] = {}
    for r in registros:
        caminho = unquote(r.caminho)
        for nome, padrao in PADROES_ATAQUE:
            if padrao.search(caminho):
                chave = (nome, r.ip)
                achado = por_padrao.setdefault(
                    chave, Achado(nome, r.ip, "padrão de ataque na URL"))
                if len(achado.exemplos) < 3:
                    achado.exemplos.append(f"{r.metodo} {r.caminho} -> {r.status}")
    achados.extend(por_padrao.values())

    # 2) Força bruta: muitas falhas de login do mesmo IP
    falhas_login: Counter = Counter()
    for r in registros:
        if "login" in r.caminho.lower() and r.status in (401, 403):
            falhas_login[r.ip] += 1
    for ip, total in falhas_login.most_common():
        if total >= LIMITE_FORCA_BRUTA:
            achados.append(Achado(
                "Força bruta (login)", ip,
                f"{total} tentativas de login recusadas (401/403)"))

    # 3) Varredura: muitos 404 do mesmo IP (procurando páginas que não existem)
    nao_encontrados: Counter = Counter(r.ip for r in registros if r.status == 404)
    for ip, total in nao_encontrados.most_common():
        if total >= LIMITE_VARREDURA:
            achados.append(Achado(
                "Varredura (404)", ip,
                f"{total} respostas 404 — provável busca por páginas/arquivos"))

    # 4) Scanners conhecidos no User-Agent
    for r in registros:
        agente = r.agente.lower()
        for scanner in SCANNERS:
            if scanner in agente:
                chave = ("Scanner conhecido", r.ip)
                if not any(a.tipo == chave[0] and a.ip == chave[1] for a in achados):
                    achados.append(Achado(
                        "Scanner conhecido", r.ip,
                        f"User-Agent identifica a ferramenta '{scanner}'",
                        [r.agente]))
                break

    ordem = {"Força bruta (login)": 0, "SQL Injection": 1, "Execução de comando": 2,
             "XSS": 3, "Path Traversal": 4, "Arquivo sensível": 5,
             "Scanner conhecido": 6, "Varredura (404)": 7}
    return sorted(achados, key=lambda a: ordem.get(a.tipo, 99))


def resumo(registros: list[Registro]) -> dict:
    por_status = Counter(r.status for r in registros)
    por_ip = Counter(r.ip for r in registros)
    por_hora = Counter(r.momento.hour for r in registros if r.momento)
    return {
        "total_requisicoes": len(registros),
        "ips_unicos": len(por_ip),
        "por_status": dict(sorted(por_status.items())),
        "top_ips": por_ip.most_common(5),
        "requisicoes_por_hora": dict(sorted(por_hora.items())),
    }


def imprimir_relatorio(registros, ignoradas, achados, dados) -> None:
    print("=" * 62)
    print("  RELATÓRIO DE SEGURANÇA — ANÁLISE DE LOGS")
    print("=" * 62)
    print(f"Requisições analisadas : {dados['total_requisicoes']}")
    print(f"IPs únicos             : {dados['ips_unicos']}")
    if ignoradas:
        print(f"Linhas fora do formato : {ignoradas} (ignoradas)")
    print("\nRespostas por código HTTP:")
    for status, total in dados["por_status"].items():
        print(f"  {status}: {total}")
    print("\nIPs que mais acessaram:")
    for ip, total in dados["top_ips"]:
        print(f"  {ip}: {total} requisições")
    if dados["requisicoes_por_hora"]:
        print("\nRequisições por hora:")
        maior = max(dados["requisicoes_por_hora"].values())
        for hora, total in dados["requisicoes_por_hora"].items():
            barra = "█" * max(1, round(total / maior * 30))
            print(f"  {hora:02d}h {barra} {total}")

    print(f"\nAchados de segurança: {len(achados)}")
    if not achados:
        print("  Nenhum padrão de ataque encontrado. ✅")
    for a in achados:
        print(f"\n  ⚠️  {a.tipo} — IP {a.ip}")
        print(f"      {a.detalhe}")
        for exemplo in a.exemplos:
            print(f"      ex.: {exemplo}")
    print()


def log_de_exemplo() -> str:
    """Log fictício: tráfego normal + ataques, pra testar sem um servidor real."""
    linhas = []
    agente = "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 Chrome/120 Safari/537.36"

    def linha(ip, hora, metodo, caminho, status, ua=agente):
        linhas.append(
            f'{ip} - - [10/Dec/2026:{hora} -0300] "{metodo} {caminho} HTTP/1.1" '
            f'{status} 1234 "-" "{ua}"')

    # Visitantes normais
    for i in range(12):
        linha("189.40.10.5", f"09:{10 + i:02d}:00", "GET", "/catalogo", 200)
    for i in range(8):
        linha("177.92.33.8", f"10:{5 + i:02d}:00", "GET", "/produto/conjunto-renda", 200)
    linha("189.40.10.5", "10:20:00", "POST", "/login", 200)

    # Ataque 1: força bruta no login
    for i in range(14):
        linha("45.155.204.7", f"03:{i:02d}:00", "POST", "/login", 401)

    # Ataque 2: SQL Injection + scanner sqlmap
    linha("45.155.204.7", "03:20:00", "GET",
          "/produto?id=1%20UNION%20SELECT%20senha%20FROM%20usuarios--", 200,
          ua="sqlmap/1.8")
    linha("45.155.204.7", "03:21:00", "GET", "/produto?id=1'%20OR%201=1--", 200,
          ua="sqlmap/1.8")

    # Ataque 3: varredura de arquivos sensíveis (404 em massa)
    for i, caminho in enumerate(["/.env", "/wp-admin", "/phpmyadmin", "/backup.zip",
                                  "/.git/config", "/admin", "/config.php.bak",
                                  "/shell.php", "/xmlrpc.php", "/.aws/credentials",
                                  "/server-status", "/debug"]):
        linha("193.32.162.9", f"04:{i:02d}:00", "GET", caminho, 404, ua="Nikto/2.5")

    # Ataque 4: path traversal e XSS
    linha("193.32.162.9", "04:30:00", "GET", "/arquivo?nome=../../etc/passwd", 403)
    linha("91.240.118.3", "05:10:00", "GET",
          "/busca?q=<script>alert(1)</script>", 200)

    return "\n".join(linhas) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Analisador de logs de segurança")
    parser.add_argument("arquivo", nargs="?", help="arquivo de log (Apache/Nginx)")
    parser.add_argument("--exemplo", action="store_true",
                        help="analisa um log de exemplo com ataques simulados")
    parser.add_argument("--json", metavar="SAIDA", help="salva o relatório em JSON")
    args = parser.parse_args(argv)

    if args.exemplo:
        texto = log_de_exemplo()
        Path("exemplo-acesso.log").write_text(texto, encoding="utf-8")
        print("(log de exemplo salvo em exemplo-acesso.log)\n")
    elif args.arquivo:
        caminho = Path(args.arquivo)
        if not caminho.exists():
            print(f"Erro: arquivo não encontrado: {caminho}", file=sys.stderr)
            return 2
        texto = caminho.read_text(encoding="utf-8", errors="replace")
    else:
        parser.print_help()
        return 2

    registros, ignoradas = ler_log(texto)
    if not registros:
        print("Nenhuma linha de log reconhecida. O formato esperado é o "
              "combinado do Apache/Nginx.", file=sys.stderr)
        return 1

    achados = analisar(registros)
    dados = resumo(registros)
    imprimir_relatorio(registros, ignoradas, achados, dados)

    if args.json:
        relatorio = {
            "resumo": dados,
            "achados": [
                {"tipo": a.tipo, "ip": a.ip, "detalhe": a.detalhe,
                 "exemplos": a.exemplos} for a in achados
            ],
        }
        Path(args.json).write_text(
            json.dumps(relatorio, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Relatório JSON salvo em {args.json}")

    return 1 if achados else 0


if __name__ == "__main__":
    sys.exit(main())
