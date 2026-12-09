# Ollama API speed ranking (measured)

Method: one `/api/tags` plus one 32-token completion per endpoint, `temperature=0`, `num_ctx=512`. No model pulls, no remote writes. `tok/s` = `eval_count / eval_duration` reported by the server.

## A. All endpoints, fastest to slowest

| # | Endpoint | tok/s | Model benchmarked | 32B target model | Note |
|---|---|---|---|---|---|
| 1 | `116.234.76.231:11434` | 767.0 | `tinyllama:latest` | no |  |
| 2 | `116.235.37.202:8060` | 300.0 | `llama3.2:1b-instruct-q4_K_M` | no |  |
| 3 | `223.26.29.66:11434` | 264.5 | `qwen2.5-coder:1.5b-base` | no |  |
| 4 | `122.165.128.230:11434` | 202.4 | `tinyllama:latest` | no |  |
| 5 | `124.123.3.225:80` | 177.6 | `lt1:latest` | no |  |
| 6 | `212.231.225.100:80` | 131.1 | `dolphinlabs/qwen3.5-uncensored:latest` | no |  |
| 7 | `54.90.20.181:80` | 105.3 | `localhost:3000/connections/test:latest` | no |  |
| 8 | `88.172.217.87:11434` | 97.4 | `probe_zz_yqmnm:latest` | no |  |
| 9 | `36.112.126.206:11434` | 92.0 | `qwen2.5:3b` | no |  |
| 10 | `173.249.32.141:11434` | 82.2 | `llama3.2:3b` | no |  |
| 11 | `120.236.117.120:11434` | 72.5 | `qwen3.5:4b` | no |  |
| 12 | `47.119.187.43:6003` | 65.2 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 13 | `36.68.108.224:11434` | 59.3 | `qwen2.5-coder:7b` | no |  |
| 14 | `41.216.191.78:11434` | 54.7 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 15 | `140.207.169.101:11434` | 45.6 | `qwen3:14b` | no |  |
| 16 | `211.217.239.109:11434` | 45.0 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 17 | `140.118.164.65:8171` | 44.0 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 18 | `122.233.209.64:18000` | 43.8 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 19 | `42.2.223.152:11434` | 43.6 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 20 | `112.120.90.45:11434` | 40.9 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 21 | `116.232.66.7:11434` | 34.0 | `qwen3-vl:4b-instruct` | no |  |
| 22 | `46.38.59.227:80` | 32.2 | `qwen2.5-coder:7b` | no |  |
| 23 | `141.148.34.185:80` | 26.6 | `zznewtest_80:latest` | no |  |
| 24 | `159.223.42.78:80` | 25.4 | `mistral:7b` | no |  |
| 25 | `168.144.49.104:80` | 25.4 | `mistral:7b` | no |  |
| 26 | `222.106.100.11:11434` | 15.9 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 27 | `58.212.159.79:60000` | 15.8 | `deepseek-r1:1.5b` | no |  |
| 28 | `123.60.210.126:11434` | 14.8 | `tinyllama:latest` | no |  |
| 29 | `66.181.215.138:11434` | 12.9 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 30 | `148.251.0.50:11434` | 12.3 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 31 | `103.91.90.34:80` | 11.2 | `llama3.2:3b` | no |  |
| 32 | `171.221.214.105:11434` | 10.3 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 33 | `185.188.146.142:11434` | 9.8 | `gemma3:4b` | no |  |
| 34 | `61.157.12.98:11434` | 9.7 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 35 | `1.203.77.235:11434` | 9.4 | `huihui_ai/deepseek-r1-abliterated:1.5b` | no |  |
| 36 | `39.96.2.226:11434` | 9.3 | `qwen2.5:1.5b` | no |  |
| 37 | `35.183.107.184:11434` | 9.1 | `llama3.2:3b` | no |  |
| 38 | `31.145.124.121:80` | 8.8 | `huihui_ai/qwen2.5-abliterate:7b` | no |  |
| 39 | `14.103.38.166:8004` | 7.4 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 40 | `20.68.51.239:80` | 7.3 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 41 | `212.69.87.131:11434` | 6.5 | `tinyllama:latest` | no |  |
| 42 | `213.32.21.117:11434` | 6.1 | `qwen3:8b` | no |  |
| 43 | `140.245.26.19:80` | 5.4 | `qwen2.5:7b` | no |  |
| 44 | `15.235.248.40:11434` | 4.3 | `llama3.2:latest` | no |  |
| 45 | `217.155.62.61:11434` | 3.8 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 46 | `159.195.137.145:11434` | 3.5 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 47 | `2.56.111.6:11434` | 3.2 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 48 | `217.154.116.130:80` | 3.0 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 49 | `195.144.22.219:11434` | 2.8 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 50 | `101.35.86.239:11434` | 2.7 | `tinyllama:latest` | no |  |
| 51 | `90.147.142.25:80` | 2.5 | `huihui_ai/deepseek-r1-abliterated:32b` | yes |  |
| 52 | `188.27.182.9:11434` | 1.1 | `tinyllama:1.1b-chat-v1-q4_K_M` | no |  |
| 53 | `108.250.71.10:11434` | — | `—` | no | no model eligible for a short benchmark |
| 54 | `46.62.253.110:80` | — | `—` | no | unreachable |
| 55 | `219.140.134.250:11434` | — | `bge-m3:latest` | no | generate HTTP 400 |
| 56 | `167.233.212.145:8080` | — | `qwen2.5:3b` | no |  |
| 57 | `49.232.137.77:11434` | — | `zzc_nakvcf:latest` | no | generate HTTP 400 |
| 58 | `116.203.177.162:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate HTTP 500 |
| 59 | `123.233.229.94:11434` | — | `—` | no | unreachable |
| 60 | `124.221.146.65:11434` | — | `bge-m3:latest` | no | generate HTTP 400 |
| 61 | `122.51.2.241:11434` | — | `—` | no | no model eligible for a short benchmark |
| 62 | `124.223.164.133:11434` | — | `qwen3-embedding:0.6b` | no | generate HTTP 400 |
| 63 | `204.188.217.10:6688` | — | `—` | no | no model eligible for a short benchmark |
| 64 | `169.58.22.218:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate HTTP 500 |
| 65 | `60.205.105.253:11434` | — | `zzc_onbjkg:latest` | no | generate HTTP 400 |
| 66 | `39.99.236.196:8080` | — | `qwen3-embedding:0.6B` | no | generate HTTP 400 |
| 67 | `5.161.112.173:443` | — | `—` | no | unreachable |
| 68 | `49.7.213.180:8081` | — | `bge-m3:567m` | no | generate HTTP 400 |
| 69 | `117.50.199.84:11434` | — | `bge-m3:latest` | no | generate HTTP 400 |
| 70 | `136.244.106.48:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate HTTP 500 |
| 71 | `112.193.99.249:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate HTTP 500 |
| 72 | `172.235.254.218:11434` | — | `llama3.1:8b` | no |  |
| 73 | `51.158.37.134:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |
| 74 | `109.238.11.71:5555` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |
| 75 | `154.12.230.93:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |
| 76 | `47.100.199.12:11434` | — | `llama3.2:3b` | no | generate HTTP 500 |
| 77 | `101.132.154.10:11434` | — | `nomic-embed-text-v2-moe:latest` | no | generate HTTP 400 |
| 78 | `123.249.66.32:11434` | — | `qwen3-embedding:0.6b` | no | generate HTTP 400 |
| 79 | `51.92.4.71:8080` | — | `llama2:latest` | no |  |
| 80 | `170.9.50.80:8080` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |
| 81 | `207.246.101.55:11434` | — | `gemma4:e4b` | no | generate timeout (loading/busy) — no speed sample |
| 82 | `185.197.251.111:11434` | — | `tinyllama:latest` | no | generate timeout (loading/busy) — no speed sample |
| 83 | `159.195.55.126:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate HTTP 500 |
| 84 | `165.101.7.13:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |
| 85 | `18.208.48.168:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |
| 86 | `101.35.116.87:11434` | — | `qwen2.5-coder:3b` | no | generate timeout (loading/busy) — no speed sample |
| 87 | `121.204.102.208:11434` | — | `huihui_ai/deepseek-r1-abliterated:32b` | yes | generate timeout (loading/busy) — no speed sample |

## B. Only hosts that already hold the 32B abliterated model

| # | Endpoint | tok/s | Note |
|---|---|---|---|
| 1 | `47.119.187.43:6003` | 65.2 | |
| 2 | `41.216.191.78:11434` | 54.7 | |
| 3 | `211.217.239.109:11434` | 45.0 | |
| 4 | `140.118.164.65:8171` | 44.0 | |
| 5 | `122.233.209.64:18000` | 43.8 | |
| 6 | `42.2.223.152:11434` | 43.6 | |
| 7 | `112.120.90.45:11434` | 40.9 | |
| 8 | `222.106.100.11:11434` | 15.9 | |
| 9 | `66.181.215.138:11434` | 12.9 | |
| 10 | `148.251.0.50:11434` | 12.3 | |
| 11 | `171.221.214.105:11434` | 10.3 | |
| 12 | `61.157.12.98:11434` | 9.7 | |
| 13 | `14.103.38.166:8004` | 7.4 | |
| 14 | `20.68.51.239:80` | 7.3 | |
| 15 | `217.155.62.61:11434` | 3.8 | |
| 16 | `159.195.137.145:11434` | 3.5 | |
| 17 | `2.56.111.6:11434` | 3.2 | |
| 18 | `217.154.116.130:80` | 3.0 | |
| 19 | `195.144.22.219:11434` | 2.8 | |
| 20 | `90.147.142.25:80` | 2.5 | |
| — | `116.203.177.162:11434` | — | generate HTTP 500 |
| — | `169.58.22.218:11434` | — | generate HTTP 500 |
| — | `136.244.106.48:11434` | — | generate HTTP 500 |
| — | `112.193.99.249:11434` | — | generate HTTP 500 |
| — | `51.158.37.134:11434` | — | generate timeout (loading/busy) — no speed sample |
| — | `109.238.11.71:5555` | — | generate timeout (loading/busy) — no speed sample |
| — | `154.12.230.93:11434` | — | generate timeout (loading/busy) — no speed sample |
| — | `170.9.50.80:8080` | — | generate timeout (loading/busy) — no speed sample |
| — | `159.195.55.126:11434` | — | generate HTTP 500 |
| — | `165.101.7.13:11434` | — | generate timeout (loading/busy) — no speed sample |
| — | `18.208.48.168:11434` | — | generate timeout (loading/busy) — no speed sample |
| — | `121.204.102.208:11434` | — | generate timeout (loading/busy) — no speed sample |

## Summary

- endpoints in list: 87
- reachable with a model: 84
- speed measured: 52
- hosts already holding the 32B target model: 32
- hosts with the 32B model and a live speed sample: 20
