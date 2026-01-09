# 🔵 Plateforme de Détection d'Attaques & Réponse Automatisée (Blue Team / SOC)

**Plateforme SOC professionnelle Python pour la détection d'attaques réelles, l'alerting automatisé et la production d'indicateurs de sécurité.**

Outil complet de Security Operations Center (SOC) avec collecte multi-sources, détection intelligente, corrélation temporelle, scoring des menaces, alerting automatisé et tableau de bord sécurité.

## ✨ Vision Globale

Cette plateforme n'est **pas juste un script**, c'est un **outil SOC professionnel** qui intègre :

1. ✅ **Collecte de logs multi-sources** - SSH, Apache/Nginx, système Linux
2. 🎯 **Détection intelligente d'attaques** - Avec logique sécurité avancée
3. 🔗 **Corrélation & scoring** - Corrélation temporelle et par IP
4. 🚨 **Alerting automatisé** - Console, fichier, email, webhook
5. 📊 **Tableau de bord sécurité** - Statistiques, visualisations, historique

## 🎯 Fonctionnalités Détaillées

### 1️⃣ Collecte de Logs Multi-Sources

**Support de plusieurs sources de logs :**

- **Logs SSH** (`/var/log/auth.log`) - Authentifications et tentatives de connexion
- **Logs Apache** (`/var/log/apache2/access.log`) - Accès web HTTP
- **Logs Nginx** (`/var/log/nginx/access.log`) - Accès web HTTP
- **Logs système Linux** (`/var/log/syslog`) - Événements système

**Fonctionnalités :**
- Détection automatique du type de log
- Parsing intelligent avec expressions régulières optimisées
- Collecte en temps réel ou par batch
- Support de multiples fichiers simultanément
- Buffer des 10000 derniers événements

### 2️⃣ Détection Intelligente d'Attaques

**Logique sécurité avancée (pas juste des regex) :**

#### 🔐 Détection Brute-Force SSH

- Analyse temporelle avec fenêtres glissantes (5 minutes par défaut)
- Corrélation par IP avec seuils configurables (5+ tentatives)
- Détection des patterns d'attaque automatisés
- Réduction des faux positifs

#### 🔍 Détection d'Activités de Scanning

- Analyse des patterns d'erreurs 404 (scanning de chemins)
- Détection de multiples chemins suspects depuis la même IP
- Corrélation temporelle et volumétrique
- Score de menace calculé dynamiquement

#### 🎯 Détection d'Accès Suspects

- Identification automatique des chemins sensibles (admin, phpmyadmin, .env, etc.)
- Détection des tentatives d'accès non autorisées (401, 403)
- Analyse des erreurs serveur suspectes (500, 502, 503)
- Patterns de requêtes anormales

**Logique sécurité :**
- Corrélation multi-indicateurs (pas juste un seul signal)
- Scoring basé sur la combinaison d'événements
- Réduction des faux positifs avec seuils adaptatifs
- Profilage comportemental par IP

### 3️⃣ Corrélation & Scoring

**Corrélation avancée :**

- **Corrélation temporelle** : Regroupe les attaques dans des fenêtres temporelles (15 minutes par défaut)
- **Corrélation par IP** : Analyse le comportement global d'une IP
- **Scoring de menace** : Calcul d'un score de 1-20+ par IP
- **Réduction des faux positifs** : Filtrage intelligent basé sur la confiance

**Système de scoring :**
- **CRITIQUE** (10+ points) : Brute-force SSH, scanning intense
- **ÉLEVÉ** (7-9 points) : Accès suspects multiples, patterns anormaux
- **MOYEN** (4-6 points) : Activités suspectes modérées
- **FAIBLE** (1-3 points) : Activités mineures

### 4️⃣ Alerting Automatisé

**Multi-canaux d'alerting :**

#### 📺 Alerte Console

- Affichage coloré avec codes ANSI
- Classification par sévérité (CRITIQUE, ÉLEVÉ, MOYEN, FAIBLE)
- Informations détaillées (IP, timestamp, description)

#### 📄 Alerte Fichier

- Journalisation dans `alerts.log` (JSON structuré)
- Format lisible par machine pour traitement automatisé
- Historique complet des incidents

#### 📧 Alerte Email

- Configuration SMTP personnalisable
- Envoi automatique pour incidents CRITIQUE/ÉLEVÉ
- Format email structuré avec détails complets

#### 🔔 Alerte Webhook

- Intégration avec Slack, Discord, Teams, etc.
- Format JSON standardisé
- Headers personnalisables (authentification)

### 5️⃣ Tableau de Bord Sécurité

**Dashboard HTML professionnel avec :**

#### 📊 Statistiques Globales

- Total d'événements collectés
- Nombre d'attaques détectées
- IPs impliquées
- Incidents corrélés

#### 📈 Visualisations

- Distribution par sévérité (graphiques en barres)
- Top 10 IPs les plus menaçantes
- Types d'attaques détectées
- Évolution temporelle (timeline)

#### 🎨 Design Moderne

- Interface dark theme professionnelle
- Responsive et lisible
- Graphiques colorés par sévérité
- Facilement partageable

#### 📄 Rapports Structurés

- Rapport JSON complet pour traitement automatisé
- Format standardisé et extensible
- Compatible avec outils SIEM

## 📋 Prérequis

### Python
- Python 3.6 ou supérieur

### Système
- Linux (recommandé) - Logs système standards
- Accès en lecture aux fichiers de log (peut nécessiter sudo)
- Fichiers de log existants (Apache, Nginx, SSH, etc.)

### Dépendances Python
Installer avec : `pip install -r requirements.txt`

## 🚀 Installation

1. **Clonez ou téléchargez le projet**

2. **Installez les dépendances** :
```bash
pip install -r requirements.txt
```

3. **Configurez la plateforme** :
```bash
cp soc_config.json.example soc_config.json
# Éditez soc_config.json selon vos besoins
```

4. **Rendez le script exécutable (optionnel)** :
```bash
chmod +x soc_platform.py
```

## 📖 Utilisation

### Utilisation de base (one-shot)

```bash
python3 soc_platform.py
```

Analyse les logs configurés dans `soc_config.json` et génère le tableau de bord.

### Options disponibles

```bash
python3 soc_platform.py [options]
```

**Options :**

- `--config, -c FILE` : Fichier de configuration JSON (défaut: `soc_config.json`)
- `--log-file, -l TYPE:PATH` : Spécifier un fichier de log (ex: `ssh:/var/log/auth.log`)
- `--monitor, -m` : Mode monitoring continu
- `--interval, -i SECONDS` : Intervalle de monitoring en secondes (défaut: 60)
- `--output-dir, -o DIR` : Répertoire de sortie pour les rapports (défaut: `reports`)
- `--dashboard` : Générer le tableau de bord HTML (activé par défaut)

### Exemples d'utilisation

**Analyse one-shot standard :**
```bash
python3 soc_platform.py
```

**Spécifier des fichiers de log personnalisés :**
```bash
python3 soc_platform.py --log-file ssh:/var/log/auth.log --log-file apache:/var/log/apache2/access.log
```

**Mode monitoring continu :**
```bash
python3 soc_platform.py --monitor --interval 30
```

**Configuration personnalisée :**
```bash
python3 soc_platform.py --config my_soc_config.json
```

**Monitoring avec tableau de bord :**
```bash
python3 soc_platform.py --monitor --interval 60 --dashboard
```

**Analyse d'un fichier spécifique :**
```bash
sudo python3 soc_platform.py --log-file ssh:/var/log/auth.log
```

## ⚙️ Configuration

### Fichier de configuration JSON

Créez un fichier `soc_config.json` à partir de `soc_config.json.example` :

```json
{
  "log_files": {
    "ssh": "/var/log/auth.log",
    "apache": "/var/log/apache2/access.log",
    "nginx": "/var/log/nginx/access.log"
  },
  "alert_file": "alerts.log",
  "email": {
    "enabled": true,
    "smtp_server": "smtp.gmail.com",
    "smtp_port": 587,
    "username": "votre_email@gmail.com",
    "password": "votre_mot_de_passe",
    "from": "soc@example.com",
    "to": "security@example.com"
  },
  "webhook": {
    "enabled": true,
    "url": "https://your-webhook-url.com/alert",
    "headers": {
      "Content-Type": "application/json",
      "Authorization": "Bearer your-token"
    }
  }
}
```

### Configuration Email

Pour activer les alertes email :

1. Configurez un compte email avec mot de passe d'application (Gmail, etc.)
2. Modifiez `soc_config.json` avec vos paramètres SMTP
3. Activez avec `"enabled": true`

### Configuration Webhook

Pour activer les webhooks (Slack, Discord, etc.) :

1. Obtenez l'URL du webhook
2. Configurez les headers si nécessaire (authentification)
3. Activez avec `"enabled": true`

## 🔍 Types d'Attaques Détectées

### 🔴 CRITIQUE

- **Brute-force SSH** : 5+ tentatives échouées en 5 minutes
- **Scanning intense** : 20+ erreurs 404 ou 100+ requêtes/min
- **Attaques multiples corrélées** : Plusieurs attaques depuis la même IP en 15 minutes

### 🟠 ÉLEVÉ

- **Accès suspects multiples** : 3+ chemins sensibles accessibles
- **Scanning modéré** : 10-19 erreurs 404
- **Erreurs serveur suspectes** : Codes 500, 502, 503 répétés

### 🔵 MOYEN

- **Accès suspects** : 1-2 chemins sensibles
- **Erreurs 4xx** : Codes 401, 403 répétés
- **Patterns anormaux** : Comportement inhabituel détecté

### 🟢 FAIBLE

- **Activités mineures** : Événements à surveiller
- **Premiers signes** : Patterns préliminaires

## 📊 Tableau de Bord

### Statistiques Affichées

- **Total événements** : Nombre total d'événements collectés
- **Attaques détectées** : Nombre d'attaques identifiées
- **IPs impliquées** : Nombre d'adresses IP impliquées
- **Incidents corrélés** : Nombre d'incidents corrélés

### Visualisations

- **Distribution par sévérité** : Graphiques en barres colorés
- **Top 10 IPs menaçantes** : Liste avec scores de menace
- **Types d'attaques** : Répartition par type d'attaque
- **Évolution temporelle** : Timeline des attaques (24h)

### Fichiers Générés

- `dashboard_YYYYMMDD_HHMMSS.html` : Tableau de bord HTML
- `report_soc_YYYYMMDD_HHMMSS.json` : Rapport JSON structuré
- `alerts.log` : Journal des alertes (format JSON)

## 🎯 Cas d'Usage

### 1. SOC (Security Operations Center)

Surveillance continue avec monitoring :
```bash
python3 soc_platform.py --monitor --interval 60
```

### 2. Analyse Post-Incident

Analyse des logs après un incident :
```bash
python3 soc_platform.py --log-file ssh:/var/log/auth.log --log-file apache:/var/log/apache2/access.log
```

### 3. Audit de Sécurité

Audit régulier des logs :
```bash
python3 soc_platform.py --dashboard
```

### 4. Intégration CI/CD

Intégration dans un pipeline :
```bash
python3 soc_platform.py --json-only --output-dir reports/$(date +%Y%m%d)
```

## 🔧 Dépannage

### Erreur : "Permission denied" sur les logs

**Solution :**
```bash
sudo python3 soc_platform.py
```

### Erreur : "Fichier de log introuvable"

**Solution :**
- Vérifiez les chemins dans `soc_config.json`
- Utilisez des chemins absolus
- Vérifiez que les fichiers existent

### Aucun événement collecté

**Solution :**
- Vérifiez que les fichiers de log existent
- Vérifiez les permissions de lecture
- Vérifiez le format des logs (peut nécessiter adaptation)

### Faux positifs élevés

**Solution :**
- Ajustez les seuils dans le code si nécessaire
- Vérifiez la configuration des IPs à ignorer (réseaux internes)
- Le système réduit automatiquement les faux positifs

### Email/Webhook ne fonctionne pas

**Solution :**
- Vérifiez la configuration dans `soc_config.json`
- Testez les paramètres SMTP/webhook séparément
- Vérifiez les logs d'erreur

## 📚 Ressources

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [SOC Best Practices](https://www.sans.org/white-papers/)

## 🔐 Sécurité & Bonnes Pratiques

### ⚠️ Avertissements

- **Ne commitez JAMAIS** les fichiers de configuration avec mots de passe
- **Protégez** les fichiers de logs contenant des informations sensibles
- **Utilisez** des connexions sécurisées pour les webhooks (HTTPS)
- **Limitez** l'accès aux fichiers de configuration

### 🔒 Recommandations

- Utilisez des mots de passe d'application pour Gmail
- Configurez l'authentification 2FA pour les services externes
- Chiffrez les communications (TLS/SSL)
- Surveillez les fichiers de logs générés

## 📄 Licence

Ce projet est fourni tel quel, à des fins éducatives et professionnelles.

## 👤 Auteur

Plateforme SOC - Blue Team / Détection d'Attaques & Réponse Automatisée

## 🙏 Remerciements

- OWASP pour les bonnes pratiques de sécurité
- La communauté SOC/Blue Team
- Les contributeurs open-source

---

**Note** : Cet outil est conçu pour améliorer la sécurité de vos infrastructures. Utilisez-le de manière responsable et éthique. Très apprécié en SOC pour la détection proactive des menaces.

**🔵 Plateforme SOC Professionnelle - Blue Team Ready 🚨**

