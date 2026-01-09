# 🚀 Guide d'Installation Rapide - Plateforme SOC

## Installation en 3 Étapes

### 1. Installer les Dépendances Python

```bash
pip install -r requirements.txt
```

Ou avec pip3 :
```bash
pip3 install -r requirements.txt
```

**Dépendances :**
- requests (pour les webhooks)

### 2. Configurer la Plateforme

```bash
cp soc_config.json.example soc_config.json
```

Éditez `soc_config.json` avec vos paramètres :
- Chemins des fichiers de log
- Configuration email (si nécessaire)
- Configuration webhook (si nécessaire)

### 3. Tester l'Installation

```bash
python3 soc_platform.py --help
```

Vous devriez voir le message d'aide s'afficher.

## Configuration des Logs

### Linux Standard

Les chemins par défaut fonctionnent généralement :
- SSH : `/var/log/auth.log`
- Apache : `/var/log/apache2/access.log`
- Nginx : `/var/log/nginx/access.log`

### macOS

Les chemins peuvent être différents :
- SSH : `/var/log/secure.log` ou système de logging
- Apache : `/usr/local/var/log/apache2/access_log`

### Accès aux Logs

Certains logs nécessitent des privilèges root :
```bash
sudo python3 soc_platform.py
```

## Configuration Email (Optionnel)

Pour activer les alertes email :

1. **Gmail** :
   - Activez l'authentification à 2 facteurs
   - Générez un mot de passe d'application
   - Utilisez ce mot de passe dans la config

2. **Autre SMTP** :
   - Configurez selon les paramètres de votre serveur SMTP

## Configuration Webhook (Optionnel)

Pour activer les webhooks (Slack, Discord, Teams) :

1. **Slack** :
   - Créez un Incoming Webhook dans Slack
   - Copiez l'URL dans la config

2. **Discord** :
   - Créez un Webhook dans votre serveur Discord
   - Copiez l'URL dans la config

## Test Rapide

Testez avec un fichier de log spécifique :
```bash
sudo python3 soc_platform.py --log-file ssh:/var/log/auth.log
```

## Mode Monitoring

Pour la surveillance continue :
```bash
sudo python3 soc_platform.py --monitor --interval 60
```

## Problèmes Courants

### ModuleNotFoundError: No module named 'requests'

**Solution :**
```bash
pip install -r requirements.txt
```

### Permission denied sur les logs

**Solution :**
```bash
sudo python3 soc_platform.py
```

### Aucun événement collecté

**Solution :**
- Vérifiez les chemins dans `soc_config.json`
- Vérifiez que les fichiers existent
- Vérifiez les permissions

### Fichier de configuration non trouvé

**Solution :**
- Créez `soc_config.json` à partir de `soc_config.json.example`
- Ou utilisez `--config` pour spécifier un autre fichier

## Prêt à Utiliser !

Une fois l'installation terminée :
```bash
sudo python3 soc_platform.py --dashboard
```

