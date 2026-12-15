# Cahier des charges

## Conception d'une plateforme de supervision et de détection des menaces dans le Cloud

> **PFA CIR, année universitaire 2026-2027** · Encadrant : Pr. JAADOUNI Hatim · Réalisation : binôme
> **Version** : 0.1, 2026-12-15 · **Statut** : à valider par l'encadrant (jalon G0)
> Documents de référence : `project-scope.md`, `requirements-traceability.csv`, `technology-decision-matrix.md`, `decision-log.md`, `risk-register.md`, `roadmap.md`, `rules-of-engagement.md`, `state-of-the-art.md`

---

## 1. Présentation du projet

### 1.1 Contexte
La migration des applications vers le Cloud élargit la surface d'attaque :
- comptes IAM compromis ;
- buckets publics ;
- clés d'API exposées ;
- conteneurs vulnérables ;
- mouvements latéraux ;
- minage de cryptomonnaie ;
- exfiltration de données.

Les outils de sécurité traditionnels ne suffisent pas dans un environnement dynamique et éphémère. Il faut collecter, corréler et analyser les journaux en continu.

### 1.2 Problématique
*Comment concevoir et déployer une plateforme capable de superviser une infrastructure Cloud, de détecter les menaces en quasi temps réel et de faciliter la réponse aux incidents ?*

### 1.3 Équipe

| Rôle | Responsabilités principales |
|---|---|
| Partenaire A, « Plateforme / Blue » | Wazuh, collecte, décodeurs, tableaux de bord, SOAR, playbooks |
| Partenaire B, « Laboratoire / Red » | Infrastructure as Code, laboratoire, scénarios d'attaque, audit CSPM |
| Les deux | Règles de détection (boucle *purple team*), rapport, soutenance, revue croisée de chaque modification |

---

## 2. Objectifs

| ID | Objectif | Critère de réussite mesurable |
|---|---|---|
| OBJ-01 | Comprendre les risques et modèles de menaces Cloud | État de l'art de 5 à 10 pages ; modèle de menaces pour chaque actif du laboratoire |
| OBJ-02 | Concevoir l'architecture de supervision | Dossier d'architecture en 5 couches, choix justifiés |
| OBJ-03 | Déployer un laboratoire Cloud vulnérable contrôlé | Reconstruction complète par code en ≤ 45 min ; destruction sans résidu |
| OBJ-04 | Mettre en place la détection | ≥ 15 règles (objectif 18) dont ≥ 2 corrélations ; tableaux de bord |
| OBJ-05 | Simuler des attaques et mesurer la détection | 6 scénarios ; taux de détection visé ≥ 80 % ; MTTD et faux positifs mesurés |
| OBJ-06 | Automatiser la réponse | 3 playbooks de bout en bout (attaque → alerte → ticket → action) |

---

## 3. Périmètre

### 3.1 Choix de la plateforme (justification détaillée : `technology-decision-matrix.md`)
Le sujet propose trois options : AWS, Azure for Students ou un Cloud privé local. Compte tenu de deux contraintes (**budget nul sans hypothèse de crédits gratuits**, **un seul poste de 16 Go de RAM**), le binôme retient une architecture **hybride, locale d'abord** :

- **Socle obligatoire.** Un « Cloud privé local » reproductible par code sur le poste du binôme :
  - trois VM Ubuntu sous Hyper-V (bastion, serveur web, nœud Kubernetes) et une VM attaquant démarrée à la demande ;
  - un cluster Kubernetes léger (k3s) dans sa propre VM ;
  - un stockage objet compatible S3 avec utilisateurs, clés d'accès et politiques (MinIO) ;
  - une base PostgreSQL ;
  - des réseaux segmentés.
- **Extension optionnelle** (après les jalons G1 et G2, sur accord explicite). Un compte AWS dédié limité aux services sans frais (IAM, CloudTrail, un bucket S3), **sans aucune ressource de calcul**, avec une alerte budgétaire à 1 USD.
- **Solution de repli.** Rejeu de jeux de données CloudTrail publics.

| Concept Cloud du sujet | Équivalent dans le laboratoire local | Extension AWS (optionnelle) |
|---|---|---|
| Réseau / VPC | Commutateur interne Hyper-V 10.10.10.0/24, NetworkPolicies | — |
| Machines virtuelles | 3 VM Hyper-V (+ VM attaquant) | — |
| Kubernetes | k3s (VM dédiée) | — |
| Stockage objet | MinIO (API S3, politiques de bucket) | 1 bucket S3 |
| IAM | Utilisateurs/clés MinIO, RBAC Kubernetes, comptes Linux | IAM |
| Base de données | PostgreSQL | — |
| Journal du plan de contrôle | Audit Kubernetes + audit MinIO | CloudTrail |

### 3.2 Inclus
Voir la priorisation MoSCoW complète dans `project-scope.md` §5 et la matrice de traçabilité.

### 3.3 Exclus
- GCP ;
- services de calcul Cloud managés (EC2, EKS, AKS) ;
- GuardDuty ;
- modules ML payants d'Elastic ;
- haute disponibilité du SIEM ;
- minage réel de cryptomonnaie ;
- toute attaque hors du laboratoire du binôme.

---

## 4. Besoins fonctionnels

### 4.1 Infrastructure supervisée (couche 1)
| ID | Besoin | Priorité |
|---|---|---|
| BF-01 | Le laboratoire comprend un réseau segmenté, 3 VM (dont le nœud Kubernetes), un cluster Kubernetes, un stockage objet, une base de données et des identités (utilisateurs/clés/rôles) | Obligatoire |
| BF-02 | Le laboratoire est créé et détruit uniquement par code (Terraform, Ansible) versionné dans Git | Obligatoire |
| BF-03 | Des faiblesses volontaires sont introduites et documentées (comptes faibles, bucket publiable, RBAC permissif, conteneur privilégié possible) | Obligatoire |

### 4.2 Collecte (couche 2)
| ID | Besoin | Priorité |
|---|---|---|
| BF-04 | Un agent Wazuh est déployé sur chaque VM et nœud | Obligatoire |
| BF-05 | Les journaux d'audit du plan de contrôle sont collectés : audit Kubernetes, audit du stockage objet (et CloudTrail si l'extension AWS est activée) | Obligatoire |
| BF-06 | Les journaux applicatifs (serveur web) et de base de données sont collectés et analysés par des décodeurs dédiés | Obligatoire |
| BF-07 | La télémétrie runtime des conteneurs (Falco) et réseau (Suricata) est collectée | Recommandé |

### 4.3 Stockage et indexation (couche 3)
| ID | Besoin | Priorité |
|---|---|---|
| BF-08 | Les événements sont indexés dans l'indexeur Wazuh (basé sur OpenSearch) | Obligatoire |
| BF-09 | Une politique de rétention et de rotation des index limite l'espace disque (≤ 30 Go) | Recommandé |

### 4.4 Analyse et détection (couche 4)
| ID | Besoin | Priorité |
|---|---|---|
| BF-10 | Une bibliothèque d'**au moins 15 règles** documentées, mappées MITRE ATT&CK, est opérationnelle | Obligatoire |
| BF-11 | Chaque règle est rédigée au format **Sigma** puis implémentée en règle Wazuh, avec des journaux de test positifs et négatifs | Obligatoire |
| BF-12 | Les 6 techniques ATT&CK citées par le sujet sont couvertes (Valid Accounts, Create Cloud Account, Unsecured Credentials, Data from Cloud Storage, Resource Hijacking, Impair Defenses) | Obligatoire |
| BF-13 | Au moins 2 règles de corrélation (par ex. force brute suivie d'une connexion réussie ; nouvelle clé suivie d'un téléchargement massif) | Obligatoire |
| BF-14 | Les alertes sont enrichies par au moins une source de *threat intelligence* (AbuseIPDB, OTX) | Obligatoire |
| BF-15 | Une matrice de couverture ATT&CK (ATT&CK Navigator) est produite | Obligatoire |
| BF-16 | Un audit de configuration (CSPM : Prowler / kube-bench) est réalisé et relié aux faiblesses du laboratoire | Recommandé |
| BF-17 | Une expérimentation de détection d'anomalies par apprentissage automatique (Isolation Forest) est menée | Optionnel |

### 4.5 Alerte, visualisation et réponse (couche 5)
| ID | Besoin | Priorité |
|---|---|---|
| BF-18 | Tableaux de bord : inventaire et santé des sources, vue SOC, couverture ATT&CK | Obligatoire |
| BF-19 | Les alertes au-dessus d'un seuil de sévérité déclenchent automatiquement un playbook SOAR (n8n) | Obligatoire |
| BF-20 | Un cas est créé automatiquement dans l'outil de gestion d'incidents (TheHive) | Obligatoire |
| BF-21 | Une notification enrichie est envoyée (Telegram) | Obligatoire |
| BF-22 | Au moins 2 actions de confinement automatiques sont disponibles (désactivation de clé, isolement de *pod*/VM, blocage d'IP) | Obligatoire |
| BF-23 | Trois playbooks sont documentés selon le cycle NIST SP 800-61 et démontrés de bout en bout | Obligatoire |

### 4.6 Validation par l'attaque
| ID | Besoin | Priorité |
|---|---|---|
| BF-24 | Les 6 scénarios du sujet sont exécutés : vol de clés, énumération IAM, exfiltration de bucket, cryptomineur (simulé), évasion de conteneur, force brute SSH | Obligatoire |
| BF-25 | Chaque exécution est consignée : scénario, technique ATT&CK, alerte générée, délai de détection, faux positifs | Obligatoire |

---

## 5. Besoins non fonctionnels

| ID | Catégorie | Exigence |
|---|---|---|
| BNF-01 | Coût | Le périmètre obligatoire est réalisable pour **0 USD**. Toute utilisation du Cloud public est optionnelle, plafonnée et suivie d'un `terraform destroy`. |
| BNF-02 | Capacité | La plateforme fonctionne sur un seul poste (16 Go RAM, ~94 Go disque libre) grâce à des profils de démarrage. Pic mémoire visé < 14 Go. |
| BNF-03 | Reproductibilité | Reconstruction complète depuis un clone Git propre en ≤ 45 min, avec des versions figées pour tous les composants. |
| BNF-04 | Performance de détection | MTTD mesuré pour chaque scénario. Objectif < 5 min pour les sources locales ; la latence propre à CloudTrail est mesurée et expliquée. |
| BNF-05 | Qualité de détection | Taux de détection visé ≥ 80 % ; faux positifs mesurés sur une période de référence d'au moins 24 h. |
| BNF-06 | Sécurité | Aucun secret dans Git (gitleaks en pré-commit et en CI) ; identifiants Cloud éphémères ; mots de passe par défaut changés ; laboratoire isolé d'Internet. |
| BNF-07 | Maintenabilité | Tout est versionné (IaC, règles, décodeurs, tableaux de bord, workflows) ; chaque modification est revue par l'autre membre du binôme. |
| BNF-08 | Éthique et légalité | Attaques limitées au laboratoire (`rules-of-engagement.md`), aucun outil offensif sur le système hôte, aucun minage réel. |
| BNF-09 | Documentation | Documentation tenue à jour à chaque sprint ; chaque règle dispose de sa fiche. |

---

## 6. Contraintes

- Délai : environ 16 semaines (8 sprints de 2 semaines). La date de soutenance reste à confirmer.
- Point d'avancement **hebdomadaire obligatoire** avec l'encadrant.
- Matériel : poste personnel (Windows 11, Hyper-V, WSL2, Docker). Un second poste peut servir d'accélérateur, jamais de dépendance.
- Aucune hypothèse de crédits Cloud gratuits.

---

## 7. Architecture et choix technologiques (résumé)

| Couche | Technologie retenue |
|---|---|
| Infrastructure supervisée | Hyper-V (3 VM Ubuntu dont un nœud k3s, + VM attaquant), MinIO, PostgreSQL ; AWS IAM/CloudTrail/S3 en option |
| Infrastructure as Code | Terraform (Hyper-V, Kubernetes, AWS), cloud-init, Ansible, Git (GitHub privé) |
| Collecte | Agent Wazuh, audit Kubernetes, audit MinIO, Falco, Suricata |
| Stockage / indexation | Indexeur Wazuh (OpenSearch) |
| Analyse / détection | Règles Wazuh issues de Sigma, corrélation, AbuseIPDB / OTX, Prowler |
| Alerte / visualisation / réponse | Tableau de bord Wazuh, n8n, TheHive, Telegram, réponse active Wazuh |
| Validation | Stratus Red Team, Atomic Red Team, Hydra, Nmap, simulateur de minage |

La justification (matrice pondérée : coût, complexité, sécurité, intégration, documentation, valeur démonstrative) figure dans `technology-decision-matrix.md`.

---

## 8. Livrables et critères d'acceptation

| N° | Livrable (sujet §4) | Critère d'acceptation | Sprint |
|---|---|---|---|
| L1 | Cahier des charges et état de l'art | Le présent document et l'état de l'art (5-10 p.) sont validés par l'encadrant | S0 |
| L2 | Dossier d'architecture | Schémas logique, réseau et flux de données ; chaque choix est relié au journal de décisions | S1 |
| L3 | Infrastructure par code, versionnée | Reconstruction et destruction démontrées depuis un clone propre | S1-S2 |
| L4 | Plateforme opérationnelle | Toutes les sources remontent ; règles actives ; tableaux de bord alimentés | S2-S4 |
| L5 | Bibliothèque de ≥ 15 règles ATT&CK | Fiche par règle (Sigma, Wazuh, tests, faux positifs) ; matrice de couverture | S3-S4 |
| L6 | Rapport de tests d'attaque | Tableau scénario / technique / alerte / délai / faux positifs | S5 |
| L7 | ≥ 3 playbooks | Documentés (NIST) et démontrés de bout en bout | S6 |
| L8 | Rapport final, présentation, démonstration | Rapport, diapositives, démonstration en direct et vidéo de secours | S7 |

---

## 9. Planning (jalons)

| Jalon | Fin de semaine | Contenu |
|---|---|---|
| G0 | 2 | Cahier des charges, état de l'art et choix technologiques validés |
| G1 | 4 | Laboratoire reproductible par code |
| G2 | 6 | Toutes les sources collectées |
| G3 | 10 | ≥ 15 règles et matrice ATT&CK |
| G4 | 12 | Rapport de tests d'attaque |
| G5 | 14 | 3 playbooks de bout en bout |
| Soutenance | 16 | Rapport final, vidéo de secours, démonstration |

Détail : `roadmap.md`.

---

## 10. Principaux risques

| Risque | Parade |
|---|---|
| RAM insuffisante pour tout exécuter simultanément | Profils de démarrage, plafond mémoire WSL2, second poste en accélérateur |
| Facturation Cloud imprévue | Socle local ; extension AWS sans calcul, alerte à 1 USD, destruction systématique |
| Dérive du périmètre (≈ 30 outils cités) | Priorisation MoSCoW ; options seulement après les jalons |
| Échec de la démonstration en direct | Vidéo de secours enregistrée une semaine avant ; procédure de démonstration scriptée |
| Laboratoire local jugé « pas assez Cloud » | Table de correspondance local ↔ Cloud ; extension AWS réelle ; validation au jalon G0 |

Registre complet : `risk-register.md`.

---

## 11. Validation

| | Nom | Date | Signature |
|---|---|---|---|
| Encadrant | Pr. JAADOUNI Hatim | | |
| Étudiant A | | | |
| Étudiant B | | | |
