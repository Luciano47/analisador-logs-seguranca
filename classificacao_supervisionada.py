#!/usr/bin/env python3
"""
Passo 6 (final) da trilha: classificação supervisionada — normal x ataque.

Nos passos 1 a 5 o sistema detectava ataque por regras, estatística e
anomalia (sem ninguém ensinar o que é ataque). Aqui é diferente:
o modelo APRENDE com exemplos rotulados — IPs que já sabemos serem
visitantes normais ou atacantes — e depois classifica IPs novos.

Modelo: regressão logística implementada do zero com numpy
(sem scikit-learn, para enxergar o aprendizado por dentro).

Uso:
    python3 classificacao_supervisionada.py                 # treina e avalia
    python3 classificacao_supervisionada.py acesso.log      # classifica um log

Dependências: pandas e numpy (pip install pandas numpy).
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from analise_pandas import log_para_dataframe, score_suspeita
from deteccao_anomalias import FEATURES, gerar_ips_simulados


# ----------------------------------------------------------------------
# Regressão logística do zero
# ----------------------------------------------------------------------

def _sigmoide(z: np.ndarray) -> np.ndarray:
    return 1 / (1 + np.exp(-z))


class RegressaoLogistica:
    """Aprende pesos que separam 'normal' (0) de 'ataque' (1)."""

    def __init__(self, taxa_aprendizado: float = 0.1, epocas: int = 1000):
        self.taxa = taxa_aprendizado
        self.epocas = epocas
        self.pesos: np.ndarray | None = None
        self.media: np.ndarray | None = None
        self.desvio: np.ndarray | None = None

    def _normalizar(self, X: np.ndarray, ajustar: bool = False) -> np.ndarray:
        if ajustar:
            self.media = X.mean(axis=0)
            self.desvio = X.std(axis=0)
            self.desvio[self.desvio == 0] = 1
        return (X - self.media) / self.desvio

    def treinar(self, X: np.ndarray, y: np.ndarray) -> "RegressaoLogistica":
        Xn = self._normalizar(X, ajustar=True)
        Xn = np.column_stack([np.ones(len(Xn)), Xn])  # viés (intercepto)
        self.pesos = np.zeros(Xn.shape[1])
        for _ in range(self.epocas):
            erro = _sigmoide(Xn @ self.pesos) - y
            gradiente = Xn.T @ erro / len(y)
            self.pesos -= self.taxa * gradiente
        return self

    def probabilidade_ataque(self, X: np.ndarray) -> np.ndarray:
        Xn = np.column_stack([np.ones(len(X)), self._normalizar(X)])
        return _sigmoide(Xn @ self.pesos)

    def classificar(self, X: np.ndarray, limiar: float = 0.5) -> np.ndarray:
        return (self.probabilidade_ataque(X) >= limiar).astype(int)


# ----------------------------------------------------------------------
# Avaliação
# ----------------------------------------------------------------------

def avaliar(y_real: np.ndarray, y_previsto: np.ndarray) -> dict:
    tp = int(((y_previsto == 1) & (y_real == 1)).sum())
    fp = int(((y_previsto == 1) & (y_real == 0)).sum())
    fn = int(((y_previsto == 0) & (y_real == 1)).sum())
    tn = int(((y_previsto == 0) & (y_real == 0)).sum())
    return {
        "acuracia": (tp + tn) / len(y_real) if len(y_real) else 0,
        "precisao": tp / (tp + fp) if tp + fp else 0,
        "revocacao": tp / (tp + fn) if tp + fn else 0,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def treinar_e_avaliar(semente: int = 7) -> RegressaoLogistica:
    """Gera IPs rotulados, separa treino/teste e mede o desempenho."""
    # Mais dados que no passo 3, para treinar e ainda sobrar teste honesto
    dados = gerar_ips_simulados(n_normais=400, n_atacantes=60, semente=semente)
    dados = dados.sample(frac=1, random_state=semente)  # embaralha
    corte = int(len(dados) * 0.75)
    treino, teste = dados.iloc[:corte], dados.iloc[corte:]

    modelo = RegressaoLogistica().treinar(
        treino[FEATURES].to_numpy(dtype=float),
        treino["atacante_real"].to_numpy(dtype=float),
    )
    previsto = modelo.classificar(teste[FEATURES].to_numpy(dtype=float))
    metricas = avaliar(teste["atacante_real"].to_numpy(dtype=int), previsto)

    print("=" * 62)
    print("  CLASSIFICAÇÃO SUPERVISIONADA — NORMAL x ATAQUE (PASSO 6)")
    print("=" * 62)
    print(f"IPs rotulados: {len(dados)} "
          f"({int(dados['atacante_real'].sum())} atacantes, "
          f"{int((~dados['atacante_real']).sum())} normais)")
    print(f"Treino: {len(treino)} IPs | Teste (nunca vistos): {len(teste)} IPs")
    print(f"\nDesempenho no teste:")
    print(f"  Acurácia   : {metricas['acuracia']:.1%}")
    print(f"  Precisão   : {metricas['precisao']:.1%} "
          f"(dos flagrados, quantos eram ataque mesmo)")
    print(f"  Revocação  : {metricas['revocacao']:.1%} "
          f"(dos ataques, quantos foram pegos)")
    print(f"  Matriz de confusão: TP={metricas['tp']} FP={metricas['fp']} "
          f"FN={metricas['fn']} TN={metricas['tn']}")
    print("\nO que o modelo aprendeu (peso de cada característica):")
    for nome, peso in sorted(zip(FEATURES, modelo.pesos[1:]),
                             key=lambda p: -abs(p[1])):
        print(f"  {nome:<16} {peso:+.2f}")
    return modelo


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Classificação supervisionada normal x ataque")
    parser.add_argument("arquivo", nargs="?",
                        help="log real para classificar (opcional)")
    args = parser.parse_args(argv)

    modelo = treinar_e_avaliar()

    if args.arquivo:
        caminho = Path(args.arquivo)
        if not caminho.exists():
            print(f"Erro: arquivo não encontrado: {caminho}", file=sys.stderr)
            return 2
        df = log_para_dataframe(
            caminho.read_text(encoding="utf-8", errors="replace"))
        if df.empty:
            print("Nenhuma linha de log reconhecida.", file=sys.stderr)
            return 1
        tabela = score_suspeita(df)
        tabela["prob_ataque"] = modelo.probabilidade_ataque(
            tabela[FEATURES].to_numpy(dtype=float)).round(3)
        tabela["classe"] = np.where(tabela["prob_ataque"] >= 0.5,
                                    "ATAQUE", "normal")
        tabela = tabela.sort_values("prob_ataque", ascending=False)
        print(f"\nClassificação dos IPs de {caminho.name}:")
        print(tabela[FEATURES + ["prob_ataque", "classe"]].to_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
