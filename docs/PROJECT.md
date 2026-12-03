# Project record\n\n## Objective\n\nFind secrets in Terraform, Helm and Kustomize files and plan migration to SOPS, Vault or external-secrets. Reports locations and rule IDs only; never prints, copies or logs a secret value.\n\n## Scope\n\n- **In scope**: CLI (`iacsec`), Go library, Lite/Pro skill packs, secret rules SK050-R01 to SK050-R08, migration skeleton generation.\n- **Out of scope**: Git history scanning, decryption of SOPS files, Vault/SOPS server operations.\n\n## Effort metrics\n\n| Metric | Value |\n|---|---|\n| Tokens (input / output) | pending measurement |\n| Hours (human) | pending measurement |\n| Cost (USD) | pending measurement |

## Factory run sk050 (measured from API usage)

| Date (UTC) | Phase | Model | Batch | Input | Output | Cache write | Cache read | Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| 2026-12-03 | generation | google/gemini-4-argon | yes | 6711 | 40404 | 0 | 0 | 0.8349 |
| 2026-12-03 | fix-1 | google/gemini-3.8-flash | no | 132879 | 1097 | 0 | 579599 | 0.1472 |
| 2026-12-03 | fix-2 | google/gemini-3.8-flash | no | 151072 | 901 | 0 | 649723 | 0.1654 |
| 2026-12-03 | fix-3 | google/gemini-3.8-flash | no | 351489 | 2233 | 0 | 446077 | 0.3054 |
| 2026-12-03 | fix-4 | google/gemini-3.8-flash | no | 100562 | 1181 | 0 | 445926 | 0.1133 |
| 2026-12-03 | audit | google/gemini-3.8-flash | no | 131152 | 725 | 0 | 580462 | 0.1446 |
| 2026-12-03 | threat-model | google/gemini-3.8-flash | no | 162872 | 844 | 0 | 65648 | 0.1302 |
| 2026-12-03 | docs | google/gemini-3.1-flash-lite | no | 5717 | 1507 | 0 | 0 | 0.0037 |

Total: $1.8449. Prices: vertex line, as measured by its adapter. Providers serve the current version of each model id, so the date tells which version answered; versions, launch stages and price sources per line are in the factory's model register (docs/MODELS.md).
