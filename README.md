# Analisador de Logs de Segurança

Trilha **segurança de dados + ciência de dados**: ler dados de acesso
(logs de servidor) e transformar em inteligência de segurança —
quem atacou, como, e quando. O projeto evolui em 5 passos:

| Passo | Arquivo | O que faz |
|---|---|---|
| 1 | `analisador_logs.py` | Detecta ataques por regras (só biblioteca padrão) |
| 2 | `analise_pandas.py` | Análise de dados com pandas + gráficos + score por IP |
| 3 | `deteccao_anomalias.py` | Machine learning: Isolation Forest do zero |
| 4 | `series_temporais.py` | Séries temporais: picos de ataque ao longo do tempo |
| 5 | `alertas_automaticos.py` | Alertas automáticos: severidade, agrupamento e cooldown |

## Passo 1 — Detecção por regras

Detecta força bruta em login, SQL Injection, XSS, path traversal,
execução de comando, busca por arquivos sensíveis (`.env`, `.git/`…),
varredura de 404 e scanners conhecidos (sqlmap, Nikto…) — inclusive
ataques codificados na URL (`%20UNION%20SELECT`).

```bash
python3 analisador_logs.py --exemplo                 # log de teste
python3 analisador_logs.py acesso.log                # log de verdade
python3 analisador_logs.py acesso.log --json relatorio.json
```

Sem dependências: só Python 3.10+. Código de saída: `0` = limpo,
`1` = achados, `2` = erro — dá pra usar em automação e alertas.

## Passo 2 — Ciência de dados com pandas

Transforma o log numa tabela (DataFrame) e responde com dados:
tráfego por hora, códigos HTTP, páginas mais acessadas e um
**score de suspeita por IP** (falhas de login, padrões de ataque,
taxa de erro). Gera gráficos PNG e exporta a tabela em CSV.

```bash
pip install pandas matplotlib
python3 analise_pandas.py exemplo-acesso.log --graficos graficos/ --csv suspeitos.csv
```

## Passo 3 — Detecção de anomalias (machine learning)

**Isolation Forest implementado do zero** com numpy: comportamento
normal é difícil de isolar (muitos cortes aleatórios); atacante é
isolado com poucos cortes. Cada IP recebe um score de anomalia
entre 0 e 1, aprendido dos dados — sem regras escritas à mão.

```bash
pip install pandas numpy
python3 deteccao_anomalias.py                 # teste: 120 visitantes + 8 atacantes simulados
python3 deteccao_anomalias.py acesso.log      # log de verdade
```

No teste simulado, o modelo detectou **8 de 8 atacantes, com
0 falsos alarmes** (precisão e revocação de 100%).

## Passo 4 — Séries temporais (picos de ataque)

Os passos 1 a 3 respondem "quem está atacando?"; este responde
"**quando** o ataque acontece?". O log é cortado em janelas de
tempo (5 minutos por padrão) e cada janela é comparada com o
comportamento típico do próprio servidor usando **z-score robusto**
(mediana + MAD, que o próprio ataque não consegue distorcer).
Com 3+ dias de log, a comparação é contra a mesma hora dos outros
dias — o pico das 14h é normal às 14h e suspeito às 3h da manhã.

```bash
pip install pandas numpy matplotlib
python3 series_temporais.py                          # teste: 3 dias simulados
python3 series_temporais.py exemplo-acesso.log --janela 1h
python3 series_temporais.py acesso.log --csv picos.csv --grafico picos.png
```

No teste simulado (3 dias de tráfego + força bruta às 3h, varredura
às 4h e rajada de SQL injection às 22h30), detectou **11 de 11
janelas de ataque, com 0 falsos alarmes** — e 0 picos no tráfego
limpo. No log de exemplo com janela de 1h, flagrou as 03h (força
bruta) e as 04h (varredura). Código de saída `1` quando há picos,
pronto para virar gatilho de alerta no passo 5.

## Passo 5 — Alertas automáticos

Detectar não basta: alguém precisa ser avisado — sem receber 14
mensagens pelo mesmo ataque. Este passo transforma os achados em
alertas prontos para WhatsApp/Telegram (texto) ou webhook (JSON),
com **severidade** (força bruta e SQL injection são CRÍTICO;
varredura de 404 é MÉDIO), **agrupamento** (14 tentativas do mesmo
IP viram 1 alerta), **cooldown** (mesmo IP+tipo não repete o alerta
por 60 min) e **escalada** (IP com 3+ tipos de ataque sobe para
CRÍTICO). Só biblioteca padrão.

```bash
python3 alertas_automaticos.py                          # teste no log de exemplo
python3 alertas_automaticos.py acesso.log --minimo critico
python3 alertas_automaticos.py acesso.log --cooldown 120 --json alertas.json
```

No log de exemplo: **8 alertas** (7 críticos após a escalada dos
dois IPs atacantes + 1 alto de XSS), em vez de dezenas de eventos
soltos. No tráfego limpo: **0 alertas**. Código de saída `1` quando
há alerta — agende no cron e use como gatilho de envio.

## Próximos passos da trilha

1. **scikit-learn** — comparar o Isolation Forest do zero com o da biblioteca
2. **Classificação supervisionada** — treinar com logs rotulados
   (normal x ataque) e medir precisão/revocação
3. **Dashboard** — painel web com os alertas e gráficos da trilha
