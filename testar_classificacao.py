#!/usr/bin/env python3
"""
testar_classificacao.py — teste do passo 6 (classificação supervisionada).

Verifica se o modelo realmente aprende a separar normal x ataque:
desempenho no teste, classificação do log de exemplo, sinais dos
pesos aprendidos e comportamento com IPs extremos.

Uso: python3 testar_classificacao.py
Código de saída: 0 = todos os testes passaram, 1 = algum falhou.
"""

import sys
from pathlib import Path

import numpy as np

from analise_pandas import log_para_dataframe, score_suspeita
from classificacao_supervisionada import RegressaoLogistica, avaliar
from deteccao_anomalias import FEATURES, gerar_ips_simulados

passou = falhou = 0


def verificar(nome: str, condicao: bool, detalhe: str = "") -> None:
    global passou, falhou
    if condicao:
        passou += 1
        print(f"  ✅ {nome}")
    else:
        falhou += 1
        print(f"  ❌ {nome}" + (f" — {detalhe}" if detalhe else ""))


def treinar_modelo(semente: int = 7):
    dados = gerar_ips_simulados(n_normais=400, n_atacantes=60, semente=semente)
    dados = dados.sample(frac=1, random_state=semente)
    corte = int(len(dados) * 0.75)
    treino, teste = dados.iloc[:corte], dados.iloc[corte:]
    modelo = RegressaoLogistica().treinar(
        treino[FEATURES].to_numpy(dtype=float),
        treino["atacante_real"].to_numpy(dtype=float),
    )
    return modelo, teste


def main() -> int:
    print("=== Teste da classificação supervisionada (passo 6) ===\n")

    modelo, teste = treinar_modelo()
    previsto = modelo.classificar(teste[FEATURES].to_numpy(dtype=float))
    m = avaliar(teste["atacante_real"].to_numpy(dtype=int), previsto)

    print("1) Desempenho em IPs nunca vistos (teste)")
    verificar("Acurácia >= 95%", m["acuracia"] >= 0.95, f"{m['acuracia']:.1%}")
    verificar("Precisão >= 90% (pouco falso alarme)",
              m["precisao"] >= 0.90, f"{m['precisao']:.1%}")
    verificar("Revocação >= 90% (pega quase todo ataque)",
              m["revocacao"] >= 0.90, f"{m['revocacao']:.1%}")

    print("\n2) O que o modelo aprendeu")
    pesos = dict(zip(FEATURES, modelo.pesos[1:]))
    verificar("Taxa de erro pesa a favor de ATAQUE", pesos["taxa_erro"] > 0)
    verificar("Falhas de login pesam a favor de ATAQUE",
              pesos["falhas_login"] > 0)
    verificar("Padrões de ataque pesam a favor de ATAQUE",
              pesos["ataques"] > 0)

    print("\n3) IPs extremos")
    visitante = np.array([[5, 0, 0, 0, 3, 0.0]])       # poucas visitas, sem erro
    atacante = np.array([[180, 160, 50, 10, 40, 0.89]])  # força bruta + varredura
    verificar("Visitante típico classificado como normal",
              modelo.classificar(visitante)[0] == 0,
              f"prob={modelo.probabilidade_ataque(visitante)[0]:.3f}")
    verificar("Atacante típico classificado como ATAQUE",
              modelo.classificar(atacante)[0] == 1,
              f"prob={modelo.probabilidade_ataque(atacante)[0]:.3f}")

    print("\n4) Log de exemplo da trilha")
    log = Path(__file__).parent / "exemplo-acesso.log"
    df = log_para_dataframe(log.read_text(encoding="utf-8", errors="replace"))
    tabela = score_suspeita(df)
    tabela["classe"] = modelo.classificar(
        tabela[FEATURES].to_numpy(dtype=float))
    verificar("IP da força bruta (45.155.204.7) é ATAQUE",
              tabela.loc["45.155.204.7", "classe"] == 1)
    verificar("IP do scanner (193.32.162.9) é ATAQUE",
              tabela.loc["193.32.162.9", "classe"] == 1)
    verificar("Visitantes normais são normal",
              tabela.loc[["189.40.10.5", "177.92.33.8"], "classe"].sum() == 0)

    print("\n5) Estabilidade (outra semente, outros dados)")
    modelo2, teste2 = treinar_modelo(semente=99)
    m2 = avaliar(teste2["atacante_real"].to_numpy(dtype=int),
                 modelo2.classificar(teste2[FEATURES].to_numpy(dtype=float)))
    verificar("Acurácia >= 95% também com outra semente",
              m2["acuracia"] >= 0.95, f"{m2['acuracia']:.1%}")

    print("\n====================================")
    print(f"Testes: {passou} passaram, {falhou} falharam")
    print("✅ Classificação aprovada" if falhou == 0
          else "❌ Classificação reprovada")
    return 0 if falhou == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
