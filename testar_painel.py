#!/usr/bin/env python3
"""Teste de prova do passo 7 (painel HTML). Rode: python3 testar_painel.py"""

from analisador_logs import analisar, ler_log, log_de_exemplo
from painel_seguranca import gerar_painel

falhas = []


def conferir(nome, condicao):
    print(f"{'✅' if condicao else '❌'} {nome}")
    if not condicao:
        falhas.append(nome)


# 1) Log de exemplo: painel mostra os mesmos achados do passo 1
registros, _ = ler_log(log_de_exemplo())
achados = analisar(registros)
painel = gerar_painel(log_de_exemplo())
conferir("painel é um HTML completo", painel.startswith("<!DOCTYPE html>") and "</html>" in painel)
conferir(f"cartão mostra {len(achados)} achados", f"<strong>{len(achados)}</strong>" in painel)
conferir("todos os tipos de achado aparecem", all(a.tipo in painel for a in achados))
conferir("gráfico por hora presente", "Requisições por hora" in painel and "barra-trilho" in painel)
conferir("sem dependência externa (sem http:// nem https://)", "http://" not in painel and "https://" not in painel)

# 2) Segurança: XSS no log NÃO pode virar código no painel
log_malicioso = (
    '198.51.100.9 - - [11/Dec/2026:10:00:00 -0300] '
    '"GET /busca?q=<script>alert(1)</script> HTTP/1.1" 200 123 "-" '
    '"<img src=x onerror=alert(2)>"\n'
)
painel_malicioso = gerar_painel(log_malicioso)
conferir("script do atacante é escapado", "<script>alert(1)</script>" not in painel_malicioso)
conferir("onerror do atacante é escapado", "<img src=x onerror" not in painel_malicioso)
conferir("ataque continua visível como texto", "&lt;script&gt;" in painel_malicioso)

# 3) Log limpo: zero achados, painel verde
log_limpo = (
    '192.0.2.1 - - [11/Dec/2026:09:00:00 -0300] "GET / HTTP/1.1" 200 500 "-" "Mozilla/5.0"\n'
    '192.0.2.2 - - [11/Dec/2026:09:01:00 -0300] "GET /sobre HTTP/1.1" 200 400 "-" "Mozilla/5.0"\n'
)
painel_limpo = gerar_painel(log_limpo)
conferir("log limpo mostra 0 achados", "<strong>0</strong>" in painel_limpo)
conferir("log limpo mostra mensagem verde", "Nenhum padrão de ataque" in painel_limpo)

print()
if falhas:
    print(f"❌ {len(falhas)} verificação(ões) falharam: {falhas}")
    raise SystemExit(1)
print("✅ PAINEL APROVADO — todas as verificações passaram.")
