#!/usr/bin/env python3
"""
Passo 7 — Painel visual de segurança (segurança de dados + ciência de dados).

Transforma o log de acesso num painel HTML único e autossuficiente
(sem internet, sem dependências): cartões com os números-chave,
gráfico de requisições por hora, códigos HTTP, IPs que mais acessaram
e a lista de achados de segurança do passo 1.

Uso:
    python3 painel_seguranca.py --exemplo            # gera painel-exemplo.html
    python3 painel_seguranca.py acesso.log           # gera painel.html
    python3 painel_seguranca.py acesso.log -o relatorio.html

Segurança: todo texto vindo do log é escapado antes de entrar no HTML —
um atacante não consegue injetar código no painel pelo caminho da URL
ou pelo User-Agent (o painel não vira ele mesmo uma vítima de XSS).
"""

import argparse
import html
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from analisador_logs import analisar, ler_log, log_de_exemplo, resumo


def _barras(itens: list[tuple[str, int]], classe: str = "") -> str:
    """Gráfico de barras horizontais em HTML/CSS puro."""
    if not itens:
        return '<p class="vazio">Sem dados.</p>'
    maior = max(total for _, total in itens)
    linhas = []
    for rotulo, total in itens:
        largura = max(2, round(total / maior * 100))
        linhas.append(
            f'<div class="barra-linha"><span class="barra-rotulo">{html.escape(rotulo)}</span>'
            f'<span class="barra-trilho"><span class="barra {classe}" '
            f'style="width:{largura}%"></span></span>'
            f'<span class="barra-valor">{total}</span></div>'
        )
    return "\n".join(linhas)


def gerar_painel(texto_log: str, titulo: str = "Painel de Segurança") -> str:
    registros, ignoradas = ler_log(texto_log)
    achados = analisar(registros)
    dados = resumo(registros)
    erros = sum(t for s, t in dados["por_status"].items() if s >= 400)
    ips_suspeitos = len({a.ip for a in achados})
    gerado_em = datetime.now().strftime("%d/%m/%Y às %H:%M")

    if achados:
        cartao_achados = f'<div class="cartao alerta"><strong>{len(achados)}</strong><span>achados de segurança</span></div>'
        itens_achados = "\n".join(
            f'<li><strong>{html.escape(a.tipo)}</strong> — IP {html.escape(a.ip)}<br>'
            f'{html.escape(a.detalhe)}'
            + "".join(f'<code>{html.escape(e)}</code>' for e in a.exemplos)
            + "</li>"
            for a in achados
        )
        bloco_achados = f'<ul class="achados">{itens_achados}</ul>'
    else:
        cartao_achados = '<div class="cartao ok"><strong>0</strong><span>achados de segurança</span></div>'
        bloco_achados = '<p class="ok-texto">Nenhum padrão de ataque encontrado. ✅</p>'

    por_hora = [(f"{h:02d}h", t) for h, t in dados["requisicoes_por_hora"].items()]
    por_status = [(str(s), t) for s, t in dados["por_status"].items()]
    top_ips = [(ip, t) for ip, t in dados["top_ips"]]

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(titulo)}</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
  main {{ max-width: 960px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 1.6rem; margin: 0 0 4px; }}
  .sub {{ color: #94a3b8; margin: 0 0 24px; }}
  .cartoes {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
  .cartao {{ background: #1e293b; border-radius: 12px; padding: 16px; text-align: center; }}
  .cartao strong {{ display: block; font-size: 2rem; }}
  .cartao span {{ color: #94a3b8; font-size: .85rem; }}
  .cartao.alerta strong {{ color: #f87171; }}
  .cartao.ok strong {{ color: #4ade80; }}
  section {{ background: #1e293b; border-radius: 12px; padding: 16px 20px; margin-top: 16px; }}
  h2 {{ font-size: 1.05rem; margin: 0 0 12px; }}
  .barra-linha {{ display: flex; align-items: center; gap: 10px; margin: 6px 0; }}
  .barra-rotulo {{ width: 130px; text-align: right; font-size: .85rem; color: #cbd5e1;
                   overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .barra-trilho {{ flex: 1; background: #334155; border-radius: 6px; height: 16px; }}
  .barra {{ display: block; height: 100%; background: #38bdf8; border-radius: 6px; }}
  .barra.erro {{ background: #f87171; }}
  .barra-valor {{ width: 48px; font-size: .85rem; }}
  .achados {{ margin: 0; padding-left: 18px; }}
  .achados li {{ margin: 10px 0; }}
  .achados code {{ display: block; background: #0f172a; border-radius: 6px;
                   padding: 6px 10px; margin-top: 4px; font-size: .8rem;
                   overflow-x: auto; white-space: nowrap; }}
  .ok-texto {{ color: #4ade80; }}
  .vazio {{ color: #94a3b8; }}
  footer {{ color: #64748b; font-size: .8rem; margin-top: 24px; text-align: center; }}
</style>
</head>
<body>
<main>
  <h1>🔐 {html.escape(titulo)}</h1>
  <p class="sub">Gerado em {gerado_em} · {dados["total_requisicoes"]} requisições analisadas
  {f'· {ignoradas} linhas fora do formato ignoradas' if ignoradas else ''}</p>

  <div class="cartoes">
    <div class="cartao"><strong>{dados["total_requisicoes"]}</strong><span>requisições</span></div>
    <div class="cartao"><strong>{dados["ips_unicos"]}</strong><span>IPs únicos</span></div>
    <div class="cartao"><strong>{erros}</strong><span>respostas de erro (4xx/5xx)</span></div>
    <div class="cartao"><strong>{ips_suspeitos}</strong><span>IPs suspeitos</span></div>
    {cartao_achados}
  </div>

  <section><h2>⚠️ Achados de segurança</h2>{bloco_achados}</section>
  <section><h2>🕐 Requisições por hora</h2>{_barras(por_hora)}</section>
  <section><h2>📡 Códigos HTTP</h2>{_barras(por_status, "erro")}</section>
  <section><h2>🌐 IPs que mais acessaram</h2>{_barras(top_ips)}</section>

  <footer>Analisador de Logs de Segurança — passo 7 · segurança de dados + ciência de dados</footer>
</main>
</body>
</html>
"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gera um painel HTML de segurança a partir de um log.")
    parser.add_argument("log", nargs="?", help="arquivo de log (Apache/Nginx)")
    parser.add_argument("--exemplo", action="store_true", help="usa o log de exemplo")
    parser.add_argument("-o", "--saida", help="arquivo HTML de saída")
    args = parser.parse_args(argv)

    if args.exemplo:
        texto = log_de_exemplo()
        saida = Path(args.saida or "painel-exemplo.html")
    elif args.log:
        caminho = Path(args.log)
        if not caminho.exists():
            print(f"Erro: arquivo não encontrado: {caminho}", file=sys.stderr)
            return 2
        texto = caminho.read_text(encoding="utf-8", errors="replace")
        saida = Path(args.saida or "painel.html")
    else:
        parser.print_usage(sys.stderr)
        return 2

    saida.write_text(gerar_painel(texto), encoding="utf-8")
    print(f"Painel gerado: {saida} — abra no navegador.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
