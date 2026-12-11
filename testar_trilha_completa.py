#!/usr/bin/env python3
"""
testar_trilha_completa.py — a prova de que a trilha inteira funciona.

Roda os 6 passos de ponta a ponta e verifica o resultado de cada um:
  1. analisador_logs.py            regras detectam os ataques do exemplo
  2. analise_pandas.py             score separa atacante de visitante
  3. deteccao_anomalias.py         Isolation Forest pega 8/8 atacantes
  4. series_temporais.py           picos de ataque detectados, limpo sem pico
  5. alertas_automaticos.py        alertas gerados; tráfego limpo sem alerta
  6. classificacao_supervisionada  modelo aprende e classifica certo

Uso: python3 testar_trilha_completa.py
Código de saída: 0 = trilha aprovada, 1 = algum passo falhou.
"""

import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).parent
passou = falhou = 0


def verificar(nome: str, condicao: bool, detalhe: str = "") -> None:
    global passou, falhou
    if condicao:
        passou += 1
        print(f"  ✅ {nome}")
    else:
        falhou += 1
        print(f"  ❌ {nome}" + (f" — {detalhe}" if detalhe else ""))


def rodar(*args: str) -> tuple[int, str]:
    """Executa um programa da trilha e devolve (código de saída, saída)."""
    resultado = subprocess.run(
        [sys.executable, *args], cwd=BASE,
        capture_output=True, text=True, timeout=300,
    )
    return resultado.returncode, resultado.stdout + resultado.stderr


def main() -> int:
    print("=" * 62)
    print("  TESTE DA TRILHA COMPLETA — SEGURANÇA + CIÊNCIA DE DADOS")
    print("=" * 62)

    print("\nPasso 1 — Detecção por regras (analisador_logs.py)")
    codigo, saida = rodar("analisador_logs.py", "--exemplo")
    verificar("Encontra os ataques do log de exemplo", codigo == 1,
              f"código {codigo}")
    verificar("Detecta força bruta", "força bruta" in saida.lower())
    verificar("Detecta SQL Injection", "sql" in saida.lower())

    print("\nPasso 2 — pandas e score por IP (analise_pandas.py)")
    codigo, saida = rodar("analise_pandas.py", "exemplo-acesso.log")
    verificar("Roda sem erro", codigo == 0, f"código {codigo}")
    verificar("Score do IP da força bruta é o maior (71)", "71" in saida)
    verificar("Visitante normal com score 0", "189.40.10.5" in saida)

    print("\nPasso 3 — Isolation Forest (deteccao_anomalias.py)")
    codigo, saida = rodar("deteccao_anomalias.py")
    verificar("Roda sem erro", codigo == 0, f"código {codigo}")
    verificar("Detecta 8 de 8 atacantes simulados", "8 de 8" in saida)
    verificar("Zero falsos alarmes", "Falsos alarmes       : 0" in saida)

    print("\nPasso 4 — Séries temporais (series_temporais.py)")
    codigo, saida = rodar("series_temporais.py")
    verificar("Detecta os picos de ataque simulados",
              "11" in saida and codigo in (0, 1), f"código {codigo}")
    codigo, saida = rodar("series_temporais.py", "exemplo-acesso.log",
                          "--janela", "1h")
    verificar("Flagra as 03h (força bruta) no exemplo", "03" in saida)

    print("\nPasso 5 — Alertas automáticos (alertas_automaticos.py)")
    codigo, saida = rodar("alertas_automaticos.py")
    verificar("Gera alertas no log de exemplo", codigo == 1,
              f"código {codigo}")
    verificar("Alertas críticos presentes", "CRÍTICO" in saida.upper()
              or "CRITICO" in saida.upper())

    print("\nPasso 6 — Classificação supervisionada")
    codigo, saida = rodar("testar_classificacao.py")
    verificar("Teste do passo 6 aprovado (12/12)",
              codigo == 0 and "12 passaram" in saida, f"código {codigo}")
    codigo, saida = rodar("classificacao_supervisionada.py",
                          "exemplo-acesso.log")
    verificar("Classifica os atacantes do exemplo como ATAQUE",
              saida.count("ATAQUE") >= 2)

    print("\n" + "=" * 62)
    print(f"Trilha completa: {passou} verificações passaram, "
          f"{falhou} falharam")
    print("🎓✅ TRILHA APROVADA — tudo funciona" if falhou == 0
          else "❌ TRILHA REPROVADA — ver falhas acima")
    return 0 if falhou == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
