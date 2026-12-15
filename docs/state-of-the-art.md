# État de l'art : supervision et détection des menaces dans le Cloud

> **PFA CIR 2026-2027** · *Conception d'une plateforme de supervision et de détection des menaces dans le Cloud* · Encadrant : Pr. JAADOUNI Hatim
> **Version** : 0.1 (brouillon Sprint 0), 2026-12-15. À relire et compléter par le binôme avant validation (livrable DEL-01).
> **Longueur visée** : 5 à 10 pages.

---

## 1. Introduction et méthodologie

La migration des systèmes d'information vers le Cloud (IaaS, PaaS, SaaS) transforme la manière dont les menaces se manifestent et dont elles doivent être détectées. Les ressources deviennent éphémères, pilotées par API et créées par code. Le périmètre réseau perd son rôle central au profit de l'**identité**. Les journaux d'audit du plan de contrôle (*control plane*) deviennent la source de vérité principale de l'activité.

Cet état de l'art répond aux axes de recherche fixés par la phase 0 du sujet :
1. le modèle de responsabilité partagée ;
2. les principales menaces Cloud (CSA *Top Threats*, OWASP Cloud-Native Top 10) ;
3. la typologie des solutions (SIEM, XDR, CSPM, CWPP, SOAR) ;
4. le cadre MITRE ATT&CK pour le Cloud.

Il couvre en complément les sources de journaux, les plateformes de détection open source, l'ingénierie de détection et la réponse à incident, afin de positionner le projet.

**Méthode.** Nous avons privilégié les sources primaires : documentation officielle des fournisseurs, publications du NIST, de la CSA, de l'OWASP et de MITRE. Les mots-clés proposés par le sujet ont servi de base (*cloud threat detection, cloud SIEM architecture, CloudTrail log analysis, MITRE ATT&CK cloud matrix, Sigma rules cloud, Wazuh AWS integration, Falco Kubernetes runtime security, CSPM vs CWPP, detection engineering*).

---

## 2. Le Cloud et le modèle de responsabilité partagée

### 2.1 Définition
Le NIST (SP 800-145) définit le Cloud computing par :
- **cinq caractéristiques** : libre-service à la demande, accès réseau étendu, mutualisation des ressources, élasticité rapide, service mesuré ;
- **trois modèles de service** : IaaS, PaaS, SaaS ;
- **quatre modèles de déploiement** : public, privé, communautaire, hybride.

Le NIST SP 800-144 complète cette définition par des recommandations de sécurité et de confidentialité pour le Cloud public.

### 2.2 Responsabilité partagée
Tous les grands fournisseurs appliquent un **modèle de responsabilité partagée**. AWS le résume ainsi : le fournisseur est responsable de la sécurité *du* Cloud (datacenters, matériel, hyperviseur, services managés) ; le client est responsable de la sécurité *dans* le Cloud (identités, configuration, données, systèmes invités, applications). La frontière se déplace selon le modèle de service :

| Couche | IaaS | PaaS | SaaS |
|---|---|---|---|
| Données, identités, accès | Client | Client | Client |
| Application | Client | Client | Fournisseur |
| Système d'exploitation, runtime | Client | Fournisseur | Fournisseur |
| Réseau virtuel, configuration | Client | Partagé | Fournisseur |
| Hyperviseur, matériel, datacenter | Fournisseur | Fournisseur | Fournisseur |

**Conséquence pour la détection.** Quel que soit le modèle, la gestion des **identités**, des **configurations** et des **données** reste à la charge du client. C'est précisément là que se concentrent les incidents observés (§3). Une plateforme de supervision Cloud doit donc d'abord surveiller le plan de contrôle (qui fait quoi, sur quelle ressource, depuis où), puis les charges de travail (VM, conteneurs).

---

## 3. Paysage des menaces Cloud

### 3.1 CSA : *Top Threats to Cloud Computing*
La Cloud Security Alliance publie périodiquement un classement des menaces fondé sur une enquête auprès d'experts. L'édition **2024** (plus de 500 experts interrogés) identifie 11 menaces. Le trio de tête est :
1. **Mauvaise configuration et contrôle des changements insuffisant**,
2. **Gestion des identités et des accès (IAM)**,
3. **Interfaces et API non sécurisées**,

suivi notamment par une stratégie de sécurité Cloud inadaptée et des ressources tierces non sécurisées. Dans l'édition 2022, l'IAM occupait la première place. Ce basculement souligne la part croissante de l'**erreur humaine et de la configuration** dans les incidents Cloud.

### 3.2 OWASP : Cloud-Native Application Security Top 10
Ce projet de l'OWASP (au stade d'incubateur) recense les risques propres aux applications cloud-native :

| ID | Risque |
|---|---|
| CNAS-1 | Configuration non sécurisée du Cloud, des conteneurs ou de l'orchestrateur |
| CNAS-2 | Failles d'injection (applicatif, événements, services Cloud) |
| CNAS-3 | Authentification et autorisation inappropriées |
| CNAS-4 | Faiblesses de la chaîne CI/CD et de la chaîne d'approvisionnement logicielle |
| CNAS-5 | Stockage non sécurisé des secrets |
| CNAS-6 | Politiques réseau trop permissives |
| CNAS-7 | Composants présentant des vulnérabilités connues |
| CNAS-8 | Gestion inadéquate des actifs |
| CNAS-9 | Quotas de ressources de calcul inadéquats |
| CNAS-10 | Journalisation et supervision inefficaces |

Le dernier point (CNAS-10) justifie directement l'objet de ce PFA.

### 3.3 Scénarios d'attaque typiques
Les incidents publics illustrent quelques chaînes d'attaque récurrentes.

- **Vol d'identifiants et accès valides.** En 2019, l'incident Capital One a combiné une vulnérabilité SSRF avec le service de métadonnées d'instance pour obtenir des identifiants temporaires, puis exfiltrer des données depuis du stockage objet. En 2024, une série de compromissions de clients d'une plateforme de données SaaS a exploité des identifiants volés (via des *infostealers*) sur des comptes dépourvus de MFA.
- **Exposition de stockage.** Des buckets rendus publics par erreur de configuration conduisent à des fuites massives.
- **Détournement de ressources (*cryptojacking*).** Des clusters Kubernetes ou des conteneurs exposés sont utilisés pour miner de la cryptomonnaie.
- **Persistance et évasion.** L'attaquant crée des utilisateurs ou des clés d'accès supplémentaires, élève ses privilèges IAM et désactive la journalisation (CloudTrail).

Ces scénarios correspondent aux six scénarios imposés par le sujet (phase 4) : vol de clés, énumération IAM, exfiltration de bucket, cryptomineur, évasion de conteneur, force brute SSH.

---

## 4. Typologie des solutions de sécurité Cloud

| Catégorie | Rôle | Données exploitées | Exemples open source |
|---|---|---|---|
| **SIEM** (*Security Information and Event Management*) | Collecte, normalisation, corrélation et alerte sur les journaux de sources hétérogènes ; investigation | Journaux système, applicatifs, réseau, Cloud | Wazuh, Elastic Security, OpenSearch Security Analytics, Graylog |
| **XDR** (*Extended Detection and Response*) | Détection et réponse unifiées sur plusieurs couches (endpoint, réseau, Cloud, identité), généralement avec agents et actions de réponse | Télémétrie endpoint + autres couches | Wazuh (se présente comme XDR + SIEM) |
| **CSPM** (*Cloud Security Posture Management*) | Audit continu de la **configuration** Cloud contre des référentiels (CIS Benchmarks, etc.) | API de configuration du fournisseur | Prowler, ScoutSuite, Cloud Custodian |
| **CWPP** (*Cloud Workload Protection Platform*) | Protection des **charges de travail** (VM, conteneurs, serverless) : vulnérabilités, durcissement, détection à l'exécution | Comportement runtime, appels système | Falco, Trivy (scan), agents EDR |
| **CIEM** (*Cloud Infrastructure Entitlement Management*) | Analyse des droits IAM excessifs | Politiques IAM, usage réel | (souvent intégré aux CNAPP) |
| **CNAPP** (*Cloud-Native Application Protection Platform*) | Convergence CSPM + CWPP + CIEM + sécurité du code | Toutes les précédentes | Offres principalement commerciales |
| **SOAR** (*Security Orchestration, Automation and Response*) | Orchestration de *playbooks* : enrichissement, création de tickets, actions de confinement automatiques | Alertes du SIEM/XDR | TheHive + Cortex, Shuffle, n8n |

**Positionnement.**
- Le **CSPM** répond à la question « *ma configuration est-elle sûre ?* » (prévention, état).
- Le **SIEM/XDR** et le **CWPP** répondent à « *que se passe-t-il ?* » (détection, événements).
- Le **SOAR** répond à « *comment réagir vite et de façon reproductible ?* ».

Une plateforme de supervision complète combine ces briques. Ce PFA associe un SIEM/XDR (Wazuh), un capteur CWPP runtime (Falco), un audit CSPM (Prowler) et un SOAR (n8n + TheHive).

---

## 5. MITRE ATT&CK pour le Cloud

### 5.1 Présentation
MITRE ATT&CK est une base de connaissances des tactiques (objectifs de l'attaquant) et des techniques (moyens) observées dans des attaques réelles. Ses matrices Cloud couvrent les plateformes **IaaS**, **SaaS**, **Office Suite** et **Identity Provider**. Une matrice **Containers** traite Docker et Kubernetes. Chaque technique décrit des procédures réelles, des sources de données pour la détecter et des mesures d'atténuation. ATT&CK sert de **langage commun** pour mesurer la couverture de détection (matrice de couverture, ATT&CK Navigator).

### 5.2 Techniques ciblées par le sujet

| Technique (sujet, phase 3) | ID ATT&CK | Exemple de détection |
|---|---|---|
| Valid Accounts: Cloud Accounts | T1078.004 | Connexion inhabituelle (pays, heure, IP), clé utilisée depuis une nouvelle source |
| Create Account: Cloud Account | T1136.003 | `CreateUser`, création de compte de service ou de clé d'accès |
| Unsecured Credentials | T1552 (.001, .005, .007) | Lecture massive de secrets, accès au service de métadonnées, API Kubernetes |
| Data from Cloud Storage | T1530 | Bucket rendu public, téléchargements massifs d'objets |
| Resource Hijacking | T1496 | Processus de minage, requêtes DNS vers des *pools* de minage, pic CPU |
| Impair Defenses: Disable or Modify Cloud Logs | T1562.008 | `StopLogging` / `DeleteTrail`, désactivation de l'audit |

D'autres techniques sont pertinentes pour le laboratoire :
- **Account Manipulation** (T1098 ; sous-techniques .001 *Additional Cloud Credentials*, .003 *Additional Cloud Roles*, .006 *Additional Container Cluster Roles*) ;
- **Cloud Infrastructure Discovery** (T1580) ;
- **Transfer Data to Cloud Account** (T1537) ;
- côté conteneurs : **Container Administration Command** (T1609), **Deploy Container** (T1610) et **Escape to Host** (T1611).

---

## 6. Sources de journaux et normalisation

### 6.1 Journaux natifs des fournisseurs

| Source | Contenu | Remarques pour la détection |
|---|---|---|
| **AWS CloudTrail** | Appels API : identité, action, ressource, IP source, résultat | Événements de *gestion* (plan de contrôle) et de *données* (ex. lecture d'objets S3, en option). Historique des événements de gestion consultable 90 jours. Livraison vers S3 par lots, en quelques minutes en moyenne. |
| **VPC Flow Logs** | Métadonnées des flux réseau (5-tuple, octets, action) | Détection de scans, d'exfiltration volumique, de communications vers des IP malveillantes |
| **CloudWatch Logs** | Journaux applicatifs et système centralisés | Source pour les agents et Lambda |
| **Amazon GuardDuty** | Détections managées à partir de CloudTrail, Flow Logs et DNS | Service payant après la période d'essai : référence de comparaison |
| **Azure Activity Log** | Opérations sur les ressources au niveau de l'abonnement | Équivalent du plan de contrôle CloudTrail |
| **Microsoft Entra ID** (sign-in / audit logs) | Authentifications, modifications d'annuaire | Détection des connexions anormales |
| **Kubernetes audit logs** | Requêtes à l'API server : utilisateur, verbe, ressource, namespace, réponse | Niveaux `None` / `Metadata` / `Request` / `RequestResponse`. Équivalent « CloudTrail » d'un cluster. |

### 6.2 Normalisation
L'hétérogénéité des formats (JSON, syslog, CEF) impose une **normalisation** pour corréler les sources. Deux schémas dominent :
- **ECS** (*Elastic Common Schema*) ;
- **OCSF** (*Open Cybersecurity Schema Framework*), standard ouvert adopté notamment par Amazon Security Lake.

Le NIST SP 800-92 (gestion des journaux de sécurité, dont une révision a été proposée en 2023) fournit le cadre méthodologique : sources, centralisation, rétention, protection de l'intégrité.

### 6.3 Agents et collecteurs
Plusieurs familles d'outils assurent la collecte :
- agents de sécurité (Wazuh agent : collecte de journaux, intégrité des fichiers, inventaire, réponse active) ;
- *shippers* (Filebeat, Auditbeat, Fluent Bit) ;
- collecteurs génériques (OpenTelemetry Collector) ;
- capteurs spécialisés : Falco pour l'exécution des conteneurs (appels système via eBPF) ; Suricata ou Zeek pour le réseau.

---

## 7. Plateformes de détection open source

| Critère | Wazuh | Elastic Security | OpenSearch + Security Analytics |
|---|---|---|---|
| Licence | GPLv2, toutes fonctions gratuites | Licence *Basic* gratuite (moteur de détection, règles préconstruites) ; ML et nombreux connecteurs payants | Apache 2.0 |
| Agent endpoint | Oui (natif) | Oui (Elastic Agent + Fleet) | Non (collecteurs tiers) |
| Moteur de règles | Règles XML (décodeurs + règles, corrélation par fréquence/séquence) | KQL/EQL/ES\|QL, règles de seuil, *new terms*, ML (payant) | Détecteurs **Sigma natifs** (plus de 2 200 règles préchargées, dont CloudTrail) |
| Intégrations Cloud | Modules AWS (CloudTrail via S3, etc.), Azure, GCP | Très nombreuses intégrations | Types de journaux prédéfinis |
| Réponse | **Réponse active** native (blocage IP, scripts) | Actions de réponse principalement dans les offres payantes | Alerting / webhooks |
| Empreinte mémoire (labo) | Modérée (nœud unique) | Élevée (Elasticsearch + Kibana + Fleet) | Faible à modérée |

Wazuh est issu du projet OSSEC. Son indexeur et son tableau de bord sont des *forks* d'OpenSearch et d'OpenSearch Dashboards, ce qui rapproche les options 1 et 3. Le choix argumenté pour ce projet est détaillé dans la matrice de décision (`technology-decision-matrix.md`).

D'autres solutions existent, comme Security Onion (distribution NSM/SIEM) ou Graylog. Elles ont été écartées car elles couvrent moins bien le Cloud ou sont trop lourdes pour un poste unique.

---

## 8. Ingénierie de détection

### 8.1 Sigma et *detection-as-code*
**Sigma** est un format générique de règles de détection en YAML, maintenu par la communauté SigmaHQ. Il décrit une détection indépendamment du SIEM cible. Des *backends* (bibliothèque pySigma) la convertissent ensuite vers le langage du SIEM (Elastic, OpenSearch, Splunk…).

L'approche ***detection-as-code*** consiste à traiter les règles comme du logiciel :
- versionnement Git ;
- revue de code ;
- tests automatisés (journaux positifs et négatifs) ;
- intégration continue ;
- documentation (technique ATT&CK, faux positifs connus, procédure de test).

### 8.2 Détection comportementale et anomalies
Au-delà des signatures, la détection Cloud s'appuie sur des **comportements** :
- connexion depuis un pays inhabituel ou *impossible travel* ;
- pic d'appels API ;
- création massive de ressources ;
- désactivation de la journalisation ;
- bucket rendu public ;
- élévation de privilèges.

Les approches statistiques et d'apprentissage automatique (par ex. **Isolation Forest**) peuvent compléter les règles pour détecter des écarts sans signature préalable. Elles introduisent toutefois des difficultés de calibration et d'explicabilité.

### 8.3 Validation : *purple teaming* et émulation d'adversaire
Une règle n'a de valeur que si elle est **vérifiée par une attaque réelle**. Le *purple teaming* associe l'attaque et la défense en boucle courte : attaquer, observer, ajuster, retester. Plusieurs outils facilitent cette démarche :
- **Stratus Red Team** : émulation granulaire de techniques Cloud et Kubernetes, avec des cycles *detonate* / *cleanup* reproductibles, étiquetés ATT&CK ;
- **Atomic Red Team** : tests atomiques par technique, notamment Linux ;
- **CloudGoat** et **TerraGoat** : environnements vulnérables par conception ;
- laboratoires d'entraînement comme flAWS.cloud.

### 8.4 Indicateurs
Les indicateurs classiques d'évaluation sont :
- le **taux de détection** (procédures détectées / procédures exécutées) ;
- le **MTTD** (*Mean Time To Detect*, délai entre l'action et l'alerte) ;
- le **taux de faux positifs**, mesuré sur une période d'activité normale ;
- la **couverture ATT&CK** (techniques couvertes / techniques ciblées).

---

## 9. Réponse à incident et automatisation

### 9.1 Cadre NIST
Le sujet cite le cycle du NIST SP 800-61 : préparation, détection et analyse, confinement, éradication, reprise, retour d'expérience. Ce cycle correspond à la **révision 2** (2012).

En **avril 2025**, le NIST a publié la **révision 3** (*Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*), qui remplace la révision 2. Elle intègre la réponse à incident dans les fonctions du **NIST CSF 2.0** :
- *Govern*, *Identify* et *Protect* constituent la préparation ;
- *Detect*, *Respond* et *Recover* constituent le cycle de réponse.

Nos playbooks suivront les phases opérationnelles classiques, tout en les rattachant aux fonctions CSF 2.0 (point de modernisation à valoriser dans le rapport).

### 9.2 SOAR
Un *playbook* SOAR enchaîne quatre types d'étapes :
- **enrichissement** : réputation d'IP via AbuseIPDB ou OTX, propriétaire de la clé ;
- **décision** : seuils, validation humaine ;
- **actions** : ticket dans TheHive, notification Telegram, désactivation d'une clé, isolement d'une VM ou d'un *pod*, blocage d'IP ;
- **traçabilité** des étapes exécutées.

Parmi les outils open source, TheHive (gestion de cas) et Cortex (analyseurs) sont souvent couplés à un orchestrateur : Shuffle, ou n8n (orchestrateur généraliste léger).

---

## 10. Synthèse et positionnement du projet

| Constat de l'état de l'art | Réponse du projet |
|---|---|
| Les incidents Cloud viennent d'abord de l'IAM, de la configuration et des données (CSA 2024) | Règles centrées sur le plan de contrôle : clés, comptes, politiques, buckets, audit |
| Le plan de contrôle (CloudTrail, audit K8s) est la source de vérité | Ingestion des journaux d'audit Kubernetes et du stockage objet ; CloudTrail réel en option (compte AWS dédié, sans ressources de calcul) |
| ATT&CK fournit un langage commun de couverture | ≥ 15 règles mappées ATT&CK + matrice de couverture (ATT&CK Navigator) |
| Les règles doivent être portables et testées | Sigma comme format source, Wazuh XML comme implémentation, tests en CI |
| Une détection non validée n'a pas de valeur | Campagne *purple team* : taux de détection, MTTD, faux positifs |
| La réponse doit être rapide et reproductible | 3 playbooks SOAR (n8n + TheHive + Telegram) avec confinement automatique |
| Contrainte de coût nul et poste unique | Laboratoire « Cloud privé local » reproductible par code (Terraform/Ansible) |

**Limites identifiées dès l'état de l'art.**
- Un laboratoire local **émule** les sources Cloud sans les reproduire entièrement.
- Les détections géographiques nécessitent des IP publiques.
- La latence de livraison de CloudTrail limite le « temps réel » à quelques minutes.

Ces limites seront mesurées et discutées dans le rapport.

---

## Références

1. NIST SP 800-145, *The NIST Definition of Cloud Computing*, 2011.
2. NIST SP 800-144, *Guidelines on Security and Privacy in Public Cloud Computing*, 2011.
3. NIST SP 800-92, *Guide to Computer Security Log Management*, 2006 (et projet de Rev. 1, 2023).
4. NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide*, 2012 ; **Rev. 3**, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*, avril 2025. https://csrc.nist.gov/pubs/sp/800/61/r3/final
5. Cloud Security Alliance, *Top Threats to Cloud Computing 2024*. https://cloudsecurityalliance.org/artifacts/top-threats-to-cloud-computing-2024
6. Cloud Security Alliance, *Top Threats to Cloud Computing: Pandemic Eleven*, 2022.
7. OWASP, *Cloud-Native Application Security Top 10*. https://owasp.org/www-project-cloud-native-application-security-top-10/
8. MITRE ATT&CK, Cloud Matrix et Containers Matrix. https://attack.mitre.org/matrices/enterprise/cloud/
9. AWS, *Shared Responsibility Model*. https://aws.amazon.com/compliance/shared-responsibility-model/
10. AWS, *AWS CloudTrail User Guide*. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/
11. Kubernetes, *Auditing*. https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
12. Wazuh, documentation officielle (dont *Monitoring AWS*). https://documentation.wazuh.com/
13. Elastic, *Elastic Security* et matrice des souscriptions. https://www.elastic.co/subscriptions
14. OpenSearch, *Security Analytics*. https://docs.opensearch.org/latest/security-analytics/
15. SigmaHQ, dépôt de règles et spécification Sigma. https://github.com/SigmaHQ/sigma
16. OCSF, *Open Cybersecurity Schema Framework*. https://schema.ocsf.io/
17. Falco, documentation officielle. https://falco.org/docs/
18. DataDog, *Stratus Red Team*. https://stratus-red-team.cloud/
19. Red Canary, *Atomic Red Team*. https://github.com/redcanaryco/atomic-red-team
20. Rhino Security Labs, *CloudGoat* ; Bridgecrew, *TerraGoat* ; S. Piper, *flAWS.cloud*.
21. CIS Benchmarks (AWS, Azure, Kubernetes). https://www.cisecurity.org/cis-benchmarks

> **À faire par le binôme** :
> - compléter la liste complète des 11 menaces CSA 2024 depuis le rapport officiel ;
> - ajouter 2 ou 3 références académiques (articles sur la détection Cloud ou l'*impossible travel*) ;
> - insérer le schéma de responsabilité partagée (draw.io).
