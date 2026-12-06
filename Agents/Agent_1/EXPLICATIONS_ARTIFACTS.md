# Agent 1 : lecture des artifacts (Trivy + SonarQube)

## 1. C'est quoi un « artifact » ?

Quand un job GitLab CI se termine, il peut garder des fichiers : ce sont ses **artifacts**.
Pour nous, deux fichiers sont importants :

| Outil | Fichier produit par le job | Ce qu'il contient |
|---|---|---|
| Trivy | `trivy-report.json` | la liste des vulnérabilités (CVE) trouvées |
| SonarQube | `.scannerwork/report-task.txt` | un petit fichier : clé du projet + numéro de l'analyse |

Avant, l'agent (mode webhook) lisait seulement le **log** des jobs en échec.
Maintenant il lit aussi ces **rapports** et il crée des `Event` pour l'agent 2.

## 2. Ce qui a été fait

### Nouveau
| Fichier | Rôle |
|---|---|
| `webhook/artifacts.py` | Le cœur : trouve les jobs concernés, télécharge le fichier, le lit, crée les `Event` |
| `tests/test_artifacts.py` | 25 tests (config, téléchargement, Trivy, SonarQube, rattrapage) |
| `tests/fixtures/trivy_report.json`, `tests/fixtures/sonar_report_task.txt` | faux rapports pour les tests |

### Modifié (petites modifications, rien d'ancien n'est cassé)
| Fichier | Ce qui change |
|---|---|
| `config/gitlab_config.py` | nouvelles options par client : `artifact_rules` et `sonarqube` |
| `config/gitlab_clients.json` | exemple de règles pour `client_test` |
| `webhook/gitlab_api.py` | nouvelle fonction `get_job_artifact` (télécharge un fichier d'artifact) |
| `webhook/processor.py` | crée les livraisons « artifact » et les traite |
| `webhook/reconciler.py` | le rattrapage lit aussi les jobs des pipelines **réussis** (si le client a des règles) |
| `webhook_server.py` | passe `sonar_factory` (utile pour les tests) |
| `normalizers/trivy_normalizer.py` | peut mettre `client_id`, `project_id` et la date du job dans l'`Event` (sans eux : comportement d'avant) |
| `normalizers/sonarqube_normalizer.py` | nouvel Event `QUALITY_GATE_FAILED` |
| `collectors/sonarqube_collector.py` | `collect_ce_task` (état de l'analyse) + quality gate d'une analyse précise |
| `.env.example` | variables SonarQube du client |

## 3. Comment ça marche

```
GitLab ──webhook──> inbox ──> processor
                                │
                                ├─ évènements d'échec (comme avant)
                                │
                                └─ pour chaque job terminé qui correspond à une règle :
                                       dépose une livraison "artifact" dans l'inbox
                                                     │
                                                     ▼
                                   télécharge le fichier (API GitLab, token read_api)
                                         │                      │
                                       Trivy                SonarQube
                                  lit le JSON          lit report-task.txt, puis
                                  filtre la gravité    interroge le serveur SonarQube
                                         │                      │
                                         └──── Event (+ contexte CI) ────> outbox ──> agent 2
```

Pourquoi une livraison séparée ? Pour que les réessais soient indépendants.
Si SonarQube est lent ou en panne, les évènements d'échec de pipeline partent quand même tout de suite.

**Pas de doublons :**
- la clé de la livraison est `artifact:client:projet:job:règle`. Le même job reçu par le Job Hook, le Pipeline Hook et le rattrapage n'est lu **qu'une fois** ;
- l'`id` de chaque `Event` est stable. Une CVE déjà envoyée n'est pas renvoyée au pipeline suivant (pendant la durée de rétention, 30 jours par défaut) ;
- pour Trivy, l'`id` contient maintenant le client et le projet : deux clients qui scannent la même image ne se cachent plus l'un l'autre.

**SonarQube : l'analyse peut ne pas être finie.** Quand le job se termine, le serveur SonarQube calcule encore parfois les résultats.
L'agent demande l'état (`ce/task`). Si c'est `PENDING` ou `IN_PROGRESS`, il réessaie plus tard (1 min, 2 min, 4 min...).

## 4. Configuration (par client)

Dans `config/gitlab_clients.json`, pour chaque client :

```json
"artifact_rules": [
  { "job_name": "trivy*", "path": "trivy-report.json", "type": "trivy", "min_severity": "MEDIUM" },
  { "job_name": "sonar*", "path": ".scannerwork/report-task.txt", "type": "sonarqube" }
],
"sonarqube": {
  "url": "${SONARQUBE_URL_CLIENT_TEST:-}",
  "token": "${SONARQUBE_TOKEN_CLIENT_TEST:-}",
  "platform": "server"
}
```

| Option | Obligatoire | Sens |
|---|---|---|
| `job_name` | oui | nom du job, avec jokers : `trivy*`, `container-scan` |
| `path` | oui | chemin du fichier DANS les artifacts (relatif, sans `..`) |
| `type` | oui | `trivy` ou `sonarqube` |
| `when` | non | `["success","failed"]` par défaut. Un job Trivy qui échoue (`--exit-code 1`) a justement trouvé des failles |
| `min_severity` | non | Trivy seulement : `UNKNOWN` `LOW` `MEDIUM` (défaut) `HIGH` `CRITICAL` |
| `max_bytes` | non | taille max du fichier (20 Mo par défaut) |
| `max_events` | non | max d'Event par rapport (500 par défaut). On garde les plus graves, le reste vient au rapport suivant |

Dans `.env` (jamais dans le JSON, jamais dans Git) :

```
GITLAB_API_TOKEN_CLIENT_TEST=...        # obligatoire pour les artifacts (droit read_api)
SONARQUBE_URL_CLIENT_TEST=https://...   # seulement si règle sonarqube
SONARQUBE_TOKEN_CLIENT_TEST=...         # token SonarQube avec droit "Browse" sur le projet
```

**Si une option manque**, l'agent démarre quand même et écrit un avertissement dans les logs :
- pas de token GitLab → les règles d'artifact sont ignorées ;
- pas d'URL/token SonarQube → seules les règles `sonarqube` sont ignorées.

Un client sans `artifact_rules` fonctionne exactement comme avant.

## 5. Ce que le client doit avoir dans son `.gitlab-ci.yml`

Le job doit **garder** le fichier, même s'il échoue : `when: always`.

```yaml
trivy_scan:
  stage: test
  image:
    name: aquasec/trivy:latest
    entrypoint: [""]
  script:
    - trivy image --format json --output trivy-report.json --exit-code 1 --severity HIGH,CRITICAL "$IMAGE"
  artifacts:
    when: always
    paths:
      - trivy-report.json
    expire_in: 1 week

sonarqube-check:
  stage: test
  image:
    name: sonarsource/sonar-scanner-cli:latest
    entrypoint: [""]
  variables:
    GIT_DEPTH: "0"
  script:
    - sonar-scanner -Dsonar.projectKey="$CI_PROJECT_NAME" -Dsonar.host.url="$SONAR_HOST_URL"
  artifacts:
    when: always
    paths:
      - .scannerwork/report-task.txt
    expire_in: 1 day
```

`SONAR_TOKEN` et `SONAR_HOST_URL` sont des variables CI/CD **masquées** dans GitLab, pas des lignes écrites dans le fichier.

## 6. Sécurité

- **L'adresse SonarQube vient de la configuration, jamais du fichier d'artifact.** `report-task.txt` contient un `serverUrl`, mais il est ignoré. Sinon un pipeline pourrait faire appeler une adresse quelconque avec notre token (un test le vérifie).
- Chemin d'artifact vérifié au démarrage : pas de `/` au début, pas de `..`, pas de `\`.
- Taille limitée pendant le téléchargement (fichier trop gros = refusé, pas chargé en mémoire).
- Tous les textes des rapports passent par `utils/redaction.py` avant de devenir un `Event` (un test avec un faux `DB_PASSWORD=...` dans une description le vérifie).
- Les tokens n'apparaissent jamais dans les `repr` ni dans les logs.

## 7. L'`Event` produit

Le contrat ne change pas (`id, timestamp, source, component, environment, event_type, severity, message, status, details`).

| | Trivy | SonarQube (issue) | SonarQube (gate) |
|---|---|---|---|
| `source` | `TRIVY` | `SONARQUBE` | `SONARQUBE` |
| `event_type` | `VULNERABILITY` | `CODE_ISSUE` | `QUALITY_GATE_FAILED` |
| `severity` | `CRITICAL/HIGH/MEDIUM/LOW` | `BLOCKER/CRITICAL/MAJOR/MINOR/INFO` | `HIGH` |
| `timestamp` | fin du job | date de création de l'issue | fin du job |

Dans `details`, deux blocs ajoutés :
- `ci` : `client_id`, `gitlab_project_id`, `project_path`, `pipeline_id`, `job_id`, `job_name`, `job_url`, `branch`, `commit_sha` ;
- `artifact` : `type` et `path`.

L'agent 2 peut donc relier une vulnérabilité à son job, son commit et sa branche.

## 8. Lancer les tests

Sur ton PC (PowerShell), dans le dossier `Agent_1` :

```powershell
python -m pytest -v
```

Les tests des artifacts n'ont besoin ni de réseau, ni de GitLab, ni de SonarQube : ils utilisent de faux serveurs.

## 9. Limites connues (à savoir)

- **SonarQube et les branches** : l'agent lit les issues de la branche principale du projet. Les branches/pull requests (SonarQube payant) ne sont pas encore gérées.
- **Format Trivy natif seulement** (`--format json`). Le format GitLab (`gl-container-scanning-report.json`) n'est pas encore lu. Dans le rapport Trivy, seules les `Vulnerabilities` sont lues (pas les misconfigurations ni les secrets).
- **Une CVE qui disparaît puis revient** ne redonne pas d'alerte tant que l'agent se souvient d'elle (30 jours par défaut, réglage `WEBHOOK_RETENTION_DAYS`), car l'`id` est stable. Si tu veux une alerte à chaque réapparition, il faut ajouter le job dans l'`id` : à décider avec l'équipe de l'agent 2.
- Si un artifact **a expiré** (`expire_in`) avant que l'agent le lise, il est ignoré (le job n'a plus de fichier). Garde `expire_in` d'au moins quelques heures.

## 10. Ce qui a été vérifié

- La suite complète passe : 64 tests réussis (un avertissement de dépréciation Starlette/httpx).
- **Non vérifié :** un vrai GitLab et un vrai SonarQube. Les tests utilisent de faux serveurs.
