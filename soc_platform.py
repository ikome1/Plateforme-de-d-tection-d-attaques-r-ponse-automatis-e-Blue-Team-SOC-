#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plateforme de Détection d'Attaques & Réponse Automatisée (Blue Team / SOC)
Collecte multi-sources, détection intelligente, corrélation, alerting et tableau de bord
"""

import argparse
import re
import json
import sys
import os
import time
import smtplib
import threading
from datetime import datetime, timedelta
from collections import defaultdict, Counter, deque
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Set
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests

# Codes couleur ANSI
class Colors:
    RESET = '\033[0m'
    BOLD = '\033[1m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'

# ============================================================================
# MODULE 1: COLLECTE DE LOGS MULTI-SOURCES
# ============================================================================

class LogCollector:
    """Collecteur de logs multi-sources"""
    
    # Patterns pour différents types de logs
    SSH_PATTERN = re.compile(
        r'(?P<date>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?sshd.*?(?P<ip>\d+\.\d+\.\d+\.\d+).*?(?P<message>.*)'
    )
    
    APACHE_PATTERN = re.compile(
        r'(?P<ip>[\d\.]+) - - \[(?P<date>[\w\s/:+-]+)\] "(?P<method>\w+) (?P<path>[^\s]+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<size>\d+)'
    )
    
    NGINX_PATTERN = re.compile(
        r'(?P<ip>[\d\.]+) - - \[(?P<date>[\w\s/:+-]+)\] "(?P<method>\w+) (?P<path>[^\s]+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<size>\d+)'
    )
    
    SYSLOG_PATTERN = re.compile(
        r'(?P<date>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?(?P<hostname>[\w\-]+).*?(?P<service>[\w\/]+).*?(?P<message>.*)'
    )
    
    BRUTEFORCE_INDICATORS = [
        'Failed password',
        'Invalid user',
        'authentication failure',
        'Connection closed by authenticating user',
        'Failed keyboard-interactive',
        'preauth'
    ]
    
    SUSPICIOUS_PATHS = [
        '/admin', '/administrator', '/wp-admin', '/wp-login.php',
        '/phpmyadmin', '/mysql', '/dbadmin', '/sql',
        '/cgi-bin', '/.env', '/.git', '/config.php',
        '/wp-config.php', '/backup', '/backup.sql',
        '/shell.php', '/cmd.php', '/eval.php',
        '/.htaccess', '/phpinfo.php', '/test.php'
    ]
    
    def __init__(self, log_files: Dict[str, str]):
        self.log_files = log_files  # {'ssh': '/var/log/auth.log', 'apache': '/var/log/apache2/access.log', ...}
        self.events = deque(maxlen=10000)  # Buffer des 10000 derniers événements
        self.running = False
    
    def detect_log_type(self, filepath: str) -> str:
        """Détecte automatiquement le type de log"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                first_lines = [f.readline() for _ in range(10)]
                content = ' '.join(first_lines)
                
                if 'sshd' in content.lower() or 'Failed password' in content:
                    return 'ssh'
                elif 'nginx' in content.lower() or 'GET /' in content:
                    return 'nginx'
                elif 'apache' in content.lower() or 'HTTP/1' in content:
                    return 'apache'
                elif 'kernel' in content.lower() or 'systemd' in content.lower():
                    return 'syslog'
                else:
                    return 'unknown'
        except:
            return 'unknown'
    
    def parse_ssh_log(self, line: str, source: str) -> Optional[Dict]:
        """Parse une ligne de log SSH"""
        if 'sshd' not in line.lower():
            return None
        
        ip_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', line)
        if not ip_match:
            return None
        
        ip = ip_match.group(1)
        is_failure = any(indicator in line for indicator in self.BRUTEFORCE_INDICATORS)
        
        return {
            'timestamp': datetime.now().isoformat(),
            'source': source,
            'type': 'ssh',
            'ip': ip,
            'message': line,
            'is_failure': is_failure,
            'event_type': 'bruteforce_attempt' if is_failure else 'ssh_event',
            'severity': 'high' if is_failure else 'low'
        }
    
    def parse_web_log(self, line: str, source: str, log_type: str) -> Optional[Dict]:
        """Parse une ligne de log web (Apache/Nginx)"""
        pattern = self.APACHE_PATTERN if log_type == 'apache' else self.NGINX_PATTERN
        match = pattern.search(line)
        
        if not match:
            return None
        
        ip = match.group('ip')
        path = match.group('path')
        status = int(match.group('status'))
        method = match.group('method')
        
        # Détecte les patterns suspects
        is_suspicious = False
        event_type = 'web_access'
        severity = 'low'
        
        # Path suspect
        if any(susp_path in path.lower() for susp_path in self.SUSPICIOUS_PATHS):
            is_suspicious = True
            event_type = 'suspicious_path_access'
            severity = 'medium'
        
        # Erreurs 4xx/5xx suspectes
        if status >= 400:
            if status == 404 and path.count('/') > 2:
                is_suspicious = True
                event_type = 'potential_scanning'
                severity = 'medium'
            elif status in [401, 403, 500, 502, 503]:
                is_suspicious = True
                event_type = 'error_status'
                severity = 'medium' if status < 500 else 'high'
        
        return {
            'timestamp': datetime.now().isoformat(),
            'source': source,
            'type': log_type,
            'ip': ip,
            'path': path,
            'method': method,
            'status': status,
            'message': line,
            'is_suspicious': is_suspicious,
            'event_type': event_type,
            'severity': severity
        }
    
    def parse_syslog(self, line: str, source: str) -> Optional[Dict]:
        """Parse une ligne de syslog système"""
        match = self.SYSLOG_PATTERN.search(line)
        
        if not match:
            return None
        
        return {
            'timestamp': datetime.now().isoformat(),
            'source': source,
            'type': 'syslog',
            'hostname': match.group('hostname'),
            'service': match.group('service'),
            'message': line,
            'event_type': 'system_event',
            'severity': 'low'
        }
    
    def collect_from_file(self, log_type: str, filepath: str) -> List[Dict]:
        """Collecte les événements d'un fichier de log"""
        if not os.path.exists(filepath):
            return []
        
        events = []
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                # Lit les dernières lignes (tail-like)
                lines = f.readlines()[-1000:]  # Dernières 1000 lignes
                
                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    
                    event = None
                    
                    if log_type == 'ssh':
                        event = self.parse_ssh_log(line, filepath)
                    elif log_type in ['apache', 'nginx']:
                        event = self.parse_web_log(line, filepath, log_type)
                    elif log_type == 'syslog':
                        event = self.parse_syslog(line, filepath)
                    
                    if event:
                        events.append(event)
                        self.events.append(event)
        
        except Exception as e:
            print(f"{Colors.RED}[!] Erreur lors de la collecte de {filepath}: {e}{Colors.RESET}")
        
        return events
    
    def collect_all(self) -> List[Dict]:
        """Collecte les événements de toutes les sources"""
        all_events = []
        
        for log_type, filepath in self.log_files.items():
            events = self.collect_from_file(log_type, filepath)
            all_events.extend(events)
            
            if events:
                print(f"{Colors.GREEN}[+] {len(events)} événement(s) collecté(s) depuis {log_type}{Colors.RESET}")
        
        return all_events

# ============================================================================
# MODULE 2: DÉTECTION INTELLIGENTE D'ATTAQUES
# ============================================================================

class AttackDetector:
    """Moteur de détection intelligente d'attaques avec logique sécurité"""
    
    def __init__(self):
        self.detected_attacks = []
        self.ip_profiles = defaultdict(lambda: {
            'ssh_failures': 0,
            'suspicious_paths': [],
            'error_statuses': [],
            'scanning_patterns': 0,
            'first_seen': None,
            'last_seen': None,
            'total_requests': 0,
            'unique_paths': set()
        })
    
    def detect_bruteforce_ssh(self, events: List[Dict], window_minutes: int = 5) -> List[Dict]:
        """Détecte les attaques brute-force SSH avec logique temporelle"""
        ssh_events = [e for e in events if e.get('type') == 'ssh' and e.get('is_failure')]
        
        if not ssh_events:
            return []
        
        # Groupe par IP et fenêtre temporelle
        ip_failures = defaultdict(list)
        
        for event in ssh_events:
            ip = event['ip']
            timestamp = datetime.fromisoformat(event['timestamp'])
            ip_failures[ip].append(timestamp)
        
        detected = []
        
        for ip, timestamps in ip_failures.items():
            # Trie par temps
            timestamps.sort()
            
            # Vérifie les fenêtres temporelles
            window_start = None
            failure_count = 0
            
            for ts in timestamps:
                if window_start is None:
                    window_start = ts
                    failure_count = 1
                elif (ts - window_start).total_seconds() <= window_minutes * 60:
                    failure_count += 1
                else:
                    # Nouvelle fenêtre
                    if failure_count >= 5:  # Seuil de détection
                        detected.append({
                            'attack_type': 'bruteforce_ssh',
                            'ip': ip,
                            'severity': 'critical',
                            'description': f'Brute-force SSH détecté: {failure_count} tentatives en {window_minutes} minutes',
                            'timestamp': window_start.isoformat(),
                            'evidence': failure_count,
                            'confidence': 'high'
                        })
                    window_start = ts
                    failure_count = 1
            
            # Vérifie la dernière fenêtre
            if failure_count >= 5:
                detected.append({
                    'attack_type': 'bruteforce_ssh',
                    'ip': ip,
                    'severity': 'critical',
                    'description': f'Brute-force SSH détecté: {failure_count} tentatives en {window_minutes} minutes',
                    'timestamp': timestamps[-1].isoformat() if timestamps else datetime.now().isoformat(),
                    'evidence': failure_count,
                    'confidence': 'high'
                })
        
        return detected
    
    def detect_scanning_activity(self, events: List[Dict]) -> List[Dict]:
        """Détecte les activités de scanning avec corrélation"""
        web_events = [e for e in events if e.get('type') in ['apache', 'nginx']]
        
        if not web_events:
            return []
        
        # Construit le profil par IP
        for event in web_events:
            ip = event['ip']
            profile = self.ip_profiles[ip]
            
            if profile['first_seen'] is None:
                profile['first_seen'] = datetime.fromisoformat(event['timestamp'])
            profile['last_seen'] = datetime.fromisoformat(event['timestamp'])
            profile['total_requests'] += 1
            profile['unique_paths'].add(event.get('path', ''))
            
            if event.get('status') == 404:
                profile['scanning_patterns'] += 1
            
            if event.get('is_suspicious'):
                if event.get('path') not in profile['suspicious_paths']:
                    profile['suspicious_paths'].append(event.get('path'))
            
            if event.get('status') >= 400:
                profile['error_statuses'].append(event.get('status'))
        
        detected = []
        
        # Analyse les profils pour détecter le scanning
        for ip, profile in self.ip_profiles.items():
            indicators = []
            score = 0
            
            # Indicateur 1: Trop d'erreurs 404
            if profile['scanning_patterns'] >= 10:
                indicators.append(f'{profile["scanning_patterns"]} erreurs 404')
                score += 5
            
            # Indicateur 2: Trop de chemins uniques
            unique_paths_count = len(profile['unique_paths'])
            if unique_paths_count >= 20:
                indicators.append(f'{unique_paths_count} chemins uniques')
                score += 3
            
            # Indicateur 3: Chemins suspects
            if len(profile['suspicious_paths']) >= 3:
                indicators.append(f'{len(profile["suspicious_paths"])} chemins suspects')
                score += 4
            
            # Indicateur 4: Volume de requêtes élevé
            if profile['total_requests'] >= 100:
                time_span = (profile['last_seen'] - profile['first_seen']).total_seconds()
                if time_span > 0:
                    rate = profile['total_requests'] / (time_span / 60)  # Requêtes par minute
                    if rate >= 10:
                        indicators.append(f'{rate:.1f} requêtes/min')
                        score += 2
            
            # Détection si score suffisant
            if score >= 7:
                severity = 'critical' if score >= 12 else 'high' if score >= 9 else 'medium'
                
                detected.append({
                    'attack_type': 'scanning_activity',
                    'ip': ip,
                    'severity': severity,
                    'description': f'Activité de scanning détectée: {", ".join(indicators)}',
                    'timestamp': profile['last_seen'].isoformat() if profile['last_seen'] else datetime.now().isoformat(),
                    'evidence': {
                        '404_count': profile['scanning_patterns'],
                        'unique_paths': unique_paths_count,
                        'suspicious_paths': profile['suspicious_paths'],
                        'total_requests': profile['total_requests'],
                        'score': score
                    },
                    'confidence': 'high' if score >= 10 else 'medium'
                })
        
        return detected
    
    def detect_suspicious_access(self, events: List[Dict]) -> List[Dict]:
        """Détecte les accès suspects aux pages sensibles"""
        web_events = [e for e in events if e.get('is_suspicious') and e.get('event_type') == 'suspicious_path_access']
        
        if not web_events:
            return []
        
        detected = []
        ip_paths = defaultdict(set)
        
        for event in web_events:
            ip = event['ip']
            path = event['path']
            ip_paths[ip].add(path)
        
        for ip, paths in ip_paths.items():
            if len(paths) >= 2:  # Plusieurs chemins suspects depuis la même IP
                detected.append({
                    'attack_type': 'suspicious_access',
                    'ip': ip,
                    'severity': 'high',
                    'description': f'Accès suspects à {len(paths)} chemins sensibles',
                    'timestamp': datetime.now().isoformat(),
                    'evidence': {
                        'suspicious_paths': list(paths)
                    },
                    'confidence': 'high'
                })
        
        return detected
    
    def detect_all(self, events: List[Dict]) -> List[Dict]:
        """Lance toutes les détections"""
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}")
        print(f"{Colors.BOLD}DÉTECTION INTELLIGENTE D'ATTAQUES{Colors.RESET}")
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}\n")
        
        all_attacks = []
        
        # Brute-force SSH
        print(f"{Colors.BLUE}[*] Détection brute-force SSH...{Colors.RESET}")
        bruteforce = self.detect_bruteforce_ssh(events)
        all_attacks.extend(bruteforce)
        if bruteforce:
            print(f"  {Colors.RED}[!] {len(bruteforce)} attaque(s) brute-force SSH détectée(s){Colors.RESET}")
        else:
            print(f"  {Colors.GREEN}[+] Aucune attaque brute-force SSH{Colors.RESET}")
        
        # Scanning
        print(f"\n{Colors.BLUE}[*] Détection activités de scanning...{Colors.RESET}")
        scanning = self.detect_scanning_activity(events)
        all_attacks.extend(scanning)
        if scanning:
            print(f"  {Colors.RED}[!] {len(scanning)} activité(s) de scanning détectée(s){Colors.RESET}")
        else:
            print(f"  {Colors.GREEN}[+] Aucune activité de scanning{Colors.RESET}")
        
        # Accès suspects
        print(f"\n{Colors.BLUE}[*] Détection accès suspects...{Colors.RESET}")
        suspicious = self.detect_suspicious_access(events)
        all_attacks.extend(suspicious)
        if suspicious:
            print(f"  {Colors.YELLOW}[!] {len(suspicious)} accès suspect(s) détecté(s){Colors.RESET}")
        else:
            print(f"  {Colors.GREEN}[+] Aucun accès suspect{Colors.RESET}")
        
        print()
        
        self.detected_attacks = all_attacks
        return all_attacks

# ============================================================================
# MODULE 3: CORRÉLATION & SCORING
# ============================================================================

class CorrelationEngine:
    """Moteur de corrélation et scoring des menaces"""
    
    def __init__(self):
        self.correlated_incidents = []
        self.ip_scores = defaultdict(int)
    
    def correlate_by_time(self, attacks: List[Dict], time_window_minutes: int = 15) -> List[Dict]:
        """Corrèle les attaques par fenêtre temporelle"""
        if not attacks:
            return []
        
        # Trie par timestamp
        sorted_attacks = sorted(attacks, key=lambda x: x.get('timestamp', ''))
        
        correlated = []
        current_group = []
        
        for attack in sorted_attacks:
            if not current_group:
                current_group.append(attack)
                continue
            
            # Vérifie si dans la même fenêtre temporelle
            last_time = datetime.fromisoformat(current_group[-1]['timestamp'])
            current_time = datetime.fromisoformat(attack['timestamp'])
            
            if (current_time - last_time).total_seconds() <= time_window_minutes * 60:
                current_group.append(attack)
            else:
                if len(current_group) >= 2:
                    correlated.append({
                        'incident_id': f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}",
                        'timestamp': current_group[0]['timestamp'],
                        'attacks': current_group,
                        'ip': current_group[0].get('ip'),
                        'severity': max(a.get('severity', 'low') for a in current_group),
                        'description': f'Incident corrélé: {len(current_group)} attaques en {time_window_minutes} minutes'
                    })
                current_group = [attack]
        
        # Traite le dernier groupe
        if len(current_group) >= 2:
            correlated.append({
                'incident_id': f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}",
                'timestamp': current_group[0]['timestamp'],
                'attacks': current_group,
                'ip': current_group[0].get('ip'),
                'severity': max(a.get('severity', 'low') for a in current_group),
                'description': f'Incident corrélé: {len(current_group)} attaques en {time_window_minutes} minutes'
            })
        
        return correlated
    
    def correlate_by_ip(self, attacks: List[Dict]) -> Dict[str, List[Dict]]:
        """Corrèle les attaques par IP"""
        ip_attacks = defaultdict(list)
        
        for attack in attacks:
            ip = attack.get('ip')
            if ip:
                ip_attacks[ip].append(attack)
        
        return dict(ip_attacks)
    
    def calculate_threat_score(self, attacks: List[Dict]) -> Dict[str, int]:
        """Calcule un score de menace par IP"""
        severity_weights = {
            'critical': 10,
            'high': 7,
            'medium': 4,
            'low': 1
        }
        
        ip_scores = defaultdict(int)
        
        for attack in attacks:
            ip = attack.get('ip')
            if not ip:
                continue
            
            severity = attack.get('severity', 'low')
            base_score = severity_weights.get(severity, 1)
            
            # Bonus pour plusieurs attaques du même type
            attack_type = attack.get('attack_type', '')
            if attack_type == 'bruteforce_ssh':
                base_score += 2
            
            ip_scores[ip] += base_score
        
        return dict(ip_scores)
    
    def reduce_false_positives(self, attacks: List[Dict]) -> List[Dict]:
        """Réduit les faux positifs avec logique sécurité"""
        filtered = []
        
        for attack in attacks:
            # Ignore les IPs locales
            ip = attack.get('ip', '')
            if ip.startswith('127.') or ip.startswith('192.168.') or ip.startswith('10.'):
                # Garde seulement si vraiment critique
                if attack.get('severity') == 'critical' and attack.get('confidence') == 'high':
                    filtered.append(attack)
                continue
            
            # Vérifie la confiance
            confidence = attack.get('confidence', 'low')
            if confidence == 'high':
                filtered.append(attack)
            elif confidence == 'medium':
                # Vérifie les preuves
                evidence = attack.get('evidence', {})
                if isinstance(evidence, dict):
                    if 'score' in evidence and evidence['score'] >= 10:
                        filtered.append(attack)
                    elif '404_count' in evidence and evidence['404_count'] >= 20:
                        filtered.append(attack)
        
        return filtered
    
    def correlate_and_score(self, attacks: List[Dict]) -> Dict:
        """Lance la corrélation et le scoring complet"""
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}")
        print(f"{Colors.BOLD}CORRÉLATION & SCORING DES MENACES{Colors.RESET}")
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}\n")
        
        # Réduction des faux positifs
        print(f"{Colors.BLUE}[*] Réduction des faux positifs...{Colors.RESET}")
        filtered_attacks = self.reduce_false_positives(attacks)
        print(f"  {Colors.GREEN}[+] {len(filtered_attacks)}/{len(attacks)} attaque(s) après filtrage{Colors.RESET}\n")
        
        # Corrélation par IP
        print(f"{Colors.BLUE}[*] Corrélation par IP...{Colors.RESET}")
        ip_correlated = self.correlate_by_ip(filtered_attacks)
        print(f"  {Colors.GREEN}[+] {len(ip_correlated)} IP(s) impliquée(s){Colors.RESET}\n")
        
        # Corrélation temporelle
        print(f"{Colors.BLUE}[*] Corrélation temporelle...{Colors.RESET}")
        time_correlated = self.correlate_by_time(filtered_attacks)
        if time_correlated:
            print(f"  {Colors.YELLOW}[!] {len(time_correlated)} incident(s) corrélé(s){Colors.RESET}")
        else:
            print(f"  {Colors.GREEN}[+] Aucun incident corrélé{Colors.RESET}")
        print()
        
        # Calcul des scores
        print(f"{Colors.BLUE}[*] Calcul des scores de menace...{Colors.RESET}")
        threat_scores = self.calculate_threat_score(filtered_attacks)
        
        if threat_scores:
            print(f"  {Colors.CYAN}Top 5 IPs les plus menaçantes:{Colors.RESET}")
            sorted_ips = sorted(threat_scores.items(), key=lambda x: x[1], reverse=True)[:5]
            for ip, score in sorted_ips:
                print(f"    {Colors.YELLOW}{ip}: {score} points{Colors.RESET}")
        print()
        
        self.ip_scores = threat_scores
        self.correlated_incidents = time_correlated
        
        return {
            'filtered_attacks': filtered_attacks,
            'ip_correlated': ip_correlated,
            'time_correlated': time_correlated,
            'threat_scores': threat_scores,
            'total_ips': len(ip_correlated),
            'total_incidents': len(time_correlated)
        }

# ============================================================================
# MODULE 4: ALERTING AUTOMATISÉ
# ============================================================================

class AlertManager:
    """Gestionnaire d'alertes automatisé"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.alert_history = []
        self.alert_file = config.get('alert_file', 'alerts.log')
    
    def console_alert(self, incident: Dict):
        """Alerte console"""
        severity = incident.get('severity', 'low')
        color = {
            'critical': Colors.RED,
            'high': Colors.YELLOW,
            'medium': Colors.BLUE,
            'low': Colors.GREEN
        }.get(severity, Colors.RESET)
        
        print(f"\n{color}{Colors.BOLD}{'!'*80}{Colors.RESET}")
        print(f"{color}{Colors.BOLD}[ALERTE] {incident.get('incident_id', 'UNKNOWN')}{Colors.RESET}")
        print(f"{color}Sévérité: {severity.upper()}{Colors.RESET}")
        print(f"{color}Description: {incident.get('description', 'N/A')}{Colors.RESET}")
        if incident.get('ip'):
            print(f"{color}IP: {incident['ip']}{Colors.RESET}")
        print(f"{color}Timestamp: {incident.get('timestamp', 'N/A')}{Colors.RESET}")
        print(f"{color}{'!'*80}{Colors.RESET}\n")
    
    def file_alert(self, incident: Dict):
        """Alerte fichier"""
        alert_entry = {
            'timestamp': datetime.now().isoformat(),
            'incident': incident
        }
        
        try:
            with open(self.alert_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(alert_entry, ensure_ascii=False) + '\n')
        except Exception as e:
            print(f"{Colors.RED}[!] Erreur lors de l'écriture de l'alerte: {e}{Colors.RESET}")
    
    def email_alert(self, incident: Dict):
        """Alerte email"""
        email_config = self.config.get('email', {})
        
        if not email_config.get('enabled'):
            return
        
        try:
            msg = MIMEMultipart()
            msg['From'] = email_config.get('from')
            msg['To'] = email_config.get('to')
            msg['Subject'] = f"[SOC ALERT] {incident.get('incident_id', 'INCIDENT')} - {incident.get('severity', 'UNKNOWN').upper()}"
            
            body = f"""
Incident détecté par la plateforme SOC:

ID: {incident.get('incident_id', 'N/A')}
Sévérité: {incident.get('severity', 'N/A')}
Description: {incident.get('description', 'N/A')}
IP: {incident.get('ip', 'N/A')}
Timestamp: {incident.get('timestamp', 'N/A')}

Détails:
{json.dumps(incident, indent=2, ensure_ascii=False)}
"""
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(email_config.get('smtp_server'), email_config.get('smtp_port', 587))
            server.starttls()
            server.login(email_config.get('username'), email_config.get('password'))
            server.send_message(msg)
            server.quit()
            
            print(f"{Colors.GREEN}[+] Alerte email envoyée{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Erreur lors de l'envoi de l'email: {e}{Colors.RESET}")
    
    def webhook_alert(self, incident: Dict):
        """Alerte webhook"""
        webhook_config = self.config.get('webhook', {})
        
        if not webhook_config.get('enabled'):
            return
        
        try:
            payload = {
                'timestamp': datetime.now().isoformat(),
                'incident': incident
            }
            
            response = requests.post(
                webhook_config.get('url'),
                json=payload,
                headers=webhook_config.get('headers', {}),
                timeout=10
            )
            
            if response.status_code == 200:
                print(f"{Colors.GREEN}[+] Alerte webhook envoyée{Colors.RESET}")
            else:
                print(f"{Colors.YELLOW}[!] Webhook retourné le code {response.status_code}{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Erreur lors de l'envoi du webhook: {e}{Colors.RESET}")
    
    def send_alert(self, incident: Dict):
        """Envoie toutes les alertes configurées"""
        # Console (toujours)
        self.console_alert(incident)
        
        # Fichier (toujours)
        self.file_alert(incident)
        
        # Email si configuré
        if self.config.get('email', {}).get('enabled'):
            self.email_alert(incident)
        
        # Webhook si configuré
        if self.config.get('webhook', {}).get('enabled'):
            self.webhook_alert(incident)
        
        self.alert_history.append({
            'timestamp': datetime.now().isoformat(),
            'incident': incident
        })
    
    def send_alerts_for_incidents(self, incidents: List[Dict]):
        """Envoie des alertes pour une liste d'incidents"""
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}")
        print(f"{Colors.BOLD}ENVOI D'ALERTES{Colors.RESET}")
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}\n")
        
        critical_high = [i for i in incidents if i.get('severity') in ['critical', 'high']]
        
        for incident in critical_high:
            self.send_alert(incident)
        
        print(f"{Colors.GREEN}[+] {len(critical_high)} alerte(s) envoyée(s){Colors.RESET}\n")

# ============================================================================
# MODULE 5: TABLEAU DE BORD SÉCURITÉ
# ============================================================================

class SecurityDashboard:
    """Tableau de bord sécurité avec statistiques"""
    
    def __init__(self, output_dir: str = 'reports'):
        self.output_dir = output_dir
        if not Path(output_dir).exists():
            Path(output_dir).mkdir(parents=True)
    
    def generate_statistics(self, correlation_results: Dict, events: List[Dict]) -> Dict:
        """Génère les statistiques d'attaques"""
        stats = {
            'total_events': len(events),
            'total_attacks': len(correlation_results.get('filtered_attacks', [])),
            'total_ips': correlation_results.get('total_ips', 0),
            'total_incidents': correlation_results.get('total_incidents', 0),
            'attack_types': Counter(),
            'severity_distribution': Counter(),
            'top_ips': [],
            'timeline': defaultdict(int)
        }
        
        # Statistiques par type d'attaque
        for attack in correlation_results.get('filtered_attacks', []):
            stats['attack_types'][attack.get('attack_type', 'unknown')] += 1
            stats['severity_distribution'][attack.get('severity', 'low')] += 1
        
        # Top IPs
        threat_scores = correlation_results.get('threat_scores', {})
        stats['top_ips'] = sorted(threat_scores.items(), key=lambda x: x[1], reverse=True)[:10]
        
        # Timeline (par heure)
        for attack in correlation_results.get('filtered_attacks', []):
            timestamp = attack.get('timestamp', '')
            if timestamp:
                try:
                    dt = datetime.fromisoformat(timestamp)
                    hour_key = dt.strftime('%Y-%m-%d %H:00')
                    stats['timeline'][hour_key] += 1
                except:
                    pass
        
        return stats
    
    def generate_dashboard(self, stats: Dict, correlation_results: Dict):
        """Génère un tableau de bord HTML"""
        filename = Path(self.output_dir) / f'dashboard_{datetime.now().strftime("%Y%m%d_%H%M%S")}.html'
        
        html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SOC Dashboard - Tableau de Bord Sécurité</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0a0e27; color: #e0e0e0; padding: 20px; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{ color: #00d4ff; margin-bottom: 30px; text-align: center; font-size: 2.5em; text-shadow: 0 0 10px #00d4ff; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin-bottom: 40px; }}
        .stat-card {{ background: linear-gradient(135deg, #1a1f3a 0%, #2a2f5a 100%); padding: 25px; border-radius: 10px; border: 1px solid #00d4ff; box-shadow: 0 0 20px rgba(0, 212, 255, 0.2); }}
        .stat-card h3 {{ color: #00d4ff; margin-bottom: 15px; font-size: 0.9em; text-transform: uppercase; }}
        .stat-card .value {{ font-size: 2.5em; font-weight: bold; color: #fff; }}
        .stat-card.critical .value {{ color: #ff4757; }}
        .stat-card.high .value {{ color: #ffa502; }}
        .stat-card.medium .value {{ color: #ffd32a; }}
        .stat-card.low .value {{ color: #2ed573; }}
        .section {{ background: #1a1f3a; padding: 30px; border-radius: 10px; margin-bottom: 30px; border: 1px solid #2a2f5a; }}
        .section h2 {{ color: #00d4ff; margin-bottom: 20px; font-size: 1.5em; border-bottom: 2px solid #00d4ff; padding-bottom: 10px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #2a2f5a; }}
        th {{ background: #0a0e27; color: #00d4ff; font-weight: bold; text-transform: uppercase; }}
        tr:hover {{ background: #2a2f5a; }}
        .ip-cell {{ font-family: monospace; color: #ffa502; }}
        .badge {{ display: inline-block; padding: 5px 10px; border-radius: 5px; font-size: 0.8em; font-weight: bold; }}
        .badge.critical {{ background: #ff4757; color: #fff; }}
        .badge.high {{ background: #ffa502; color: #fff; }}
        .badge.medium {{ background: #ffd32a; color: #000; }}
        .badge.low {{ background: #2ed573; color: #000; }}
        .chart-container {{ background: #0a0e27; padding: 20px; border-radius: 10px; margin-top: 20px; }}
        .bar {{ background: #00d4ff; height: 30px; margin: 10px 0; border-radius: 5px; display: flex; align-items: center; padding: 0 10px; color: #000; font-weight: bold; }}
        .footer {{ text-align: center; margin-top: 40px; padding-top: 20px; border-top: 1px solid #2a2f5a; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔵 SOC DASHBOARD - Tableau de Bord Sécurité</h1>
        <p style="text-align: center; color: #666; margin-bottom: 40px;">Généré le {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        
        <div class="stats-grid">
            <div class="stat-card">
                <h3>Total Événements</h3>
                <div class="value">{stats['total_events']}</div>
            </div>
            <div class="stat-card critical">
                <h3>Attaques Détectées</h3>
                <div class="value">{stats['total_attacks']}</div>
            </div>
            <div class="stat-card high">
                <h3>IPs Impliquées</h3>
                <div class="value">{stats['total_ips']}</div>
            </div>
            <div class="stat-card medium">
                <h3>Incidents Corrélés</h3>
                <div class="value">{stats['total_incidents']}</div>
            </div>
        </div>
        
        <div class="section">
            <h2>📊 Distribution par Sévérité</h2>
            <div class="chart-container">
"""
        
        # Distribution par sévérité
        for severity in ['critical', 'high', 'medium', 'low']:
            count = stats['severity_distribution'].get(severity, 0)
            if stats['total_attacks'] > 0:
                percentage = (count / stats['total_attacks']) * 100
            else:
                percentage = 0
            width = percentage * 2  # Multiplier pour la visibilité
            
            html += f"""
                <div style="margin: 10px 0;">
                    <strong>{severity.upper()}:</strong> {count} ({percentage:.1f}%)
                    <div class="bar" style="width: {width}px; background: {'#ff4757' if severity == 'critical' else '#ffa502' if severity == 'high' else '#ffd32a' if severity == 'medium' else '#2ed573'};">
                        {count}
                    </div>
                </div>
"""
        
        html += """
            </div>
        </div>
        
        <div class="section">
            <h2>🎯 Top 10 IPs les Plus Menaçantes</h2>
            <table>
                <tr>
                    <th>Rang</th>
                    <th>Adresse IP</th>
                    <th>Score de Menace</th>
                    <th>Statut</th>
                </tr>
"""
        
        # Top IPs
        for i, (ip, score) in enumerate(stats['top_ips'], 1):
            status_class = 'critical' if score >= 20 else 'high' if score >= 10 else 'medium'
            html += f"""
                <tr>
                    <td>{i}</td>
                    <td class="ip-cell">{ip}</td>
                    <td>{score} points</td>
                    <td><span class="badge {status_class}">{status_class.upper()}</span></td>
                </tr>
"""
        
        html += """
            </table>
        </div>
        
        <div class="section">
            <h2>🔍 Types d'Attaques Détectées</h2>
            <table>
                <tr>
                    <th>Type d'Attaque</th>
                    <th>Nombre</th>
                    <th>Pourcentage</th>
                </tr>
"""
        
        # Types d'attaques
        for attack_type, count in stats['attack_types'].most_common():
            if stats['total_attacks'] > 0:
                percentage = (count / stats['total_attacks']) * 100
            else:
                percentage = 0
            html += f"""
                <tr>
                    <td>{attack_type.replace('_', ' ').title()}</td>
                    <td>{count}</td>
                    <td>{percentage:.1f}%</td>
                </tr>
"""
        
        html += """
            </table>
        </div>
        
        <div class="section">
            <h2>⏱️ Évolution Temporelle</h2>
            <div class="chart-container">
"""
        
        # Timeline
        sorted_timeline = sorted(stats['timeline'].items())
        max_count = max(stats['timeline'].values()) if stats['timeline'] else 1
        
        for hour, count in sorted_timeline[-24:]:  # Dernières 24 heures
            width_percentage = (count / max_count) * 100
            html += f"""
                <div style="margin: 10px 0;">
                    <strong>{hour}:</strong> {count} attaque(s)
                    <div class="bar" style="width: {width_percentage}%;">
                        {count}
                    </div>
                </div>
"""
        
        html += """
            </div>
        </div>
        
        <div class="footer">
            <p>Plateforme SOC - Blue Team / Détection d'Attaques & Réponse Automatisée</p>
            <p>© 2024 - Dashboard généré automatiquement</p>
        </div>
    </div>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html)
        
        return str(filename)
    
    def generate_json_report(self, stats: Dict, correlation_results: Dict) -> str:
        """Génère un rapport JSON complet"""
        filename = Path(self.output_dir) / f'report_soc_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        
        report = {
            'metadata': {
                'generation_date': datetime.now().isoformat(),
                'report_version': '1.0',
                'tool': 'SOC Platform - Blue Team'
            },
            'statistics': stats,
            'correlation_results': {
                'filtered_attacks': correlation_results.get('filtered_attacks', []),
                'ip_correlated': {k: len(v) for k, v in correlation_results.get('ip_correlated', {}).items()},
                'threat_scores': correlation_results.get('threat_scores', {}),
                'total_incidents': correlation_results.get('total_incidents', 0)
            }
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        
        return str(filename)

# ============================================================================
# MAIN - ORCHESTRATEUR PRINCIPAL
# ============================================================================

def load_config(config_file: str = 'soc_config.json') -> Dict:
    """Charge la configuration depuis un fichier JSON"""
    default_config = {
        'log_files': {
            'ssh': '/var/log/auth.log',
            'apache': '/var/log/apache2/access.log',
            'nginx': '/var/log/nginx/access.log'
        },
        'alert_file': 'alerts.log',
        'email': {
            'enabled': False
        },
        'webhook': {
            'enabled': False
        }
    }
    
    if os.path.exists(config_file):
        try:
            with open(config_file, 'r', encoding='utf-8') as f:
                user_config = json.load(f)
                default_config.update(user_config)
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Erreur lors du chargement de la config: {e}{Colors.RESET}")
    
    return default_config

def main():
    parser = argparse.ArgumentParser(
        description='Plateforme de Détection d\'Attaques & Réponse Automatisée (Blue Team / SOC)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  python soc_platform.py
  python soc_platform.py --log-file ssh:/var/log/auth.log
  python soc_platform.py --config my_config.json
  python soc_platform.py --monitor --interval 60
        """
    )
    
    parser.add_argument('--config', '-c', default='soc_config.json',
                       help='Fichier de configuration JSON (défaut: soc_config.json)')
    parser.add_argument('--log-file', '-l', action='append',
                       help='Fichier de log (format: type:chemin, ex: ssh:/var/log/auth.log)')
    parser.add_argument('--monitor', '-m', action='store_true',
                       help='Mode monitoring continu')
    parser.add_argument('--interval', '-i', type=int, default=60,
                       help='Intervalle de monitoring en secondes (défaut: 60)')
    parser.add_argument('--output-dir', '-o', default='reports',
                       help='Répertoire de sortie (défaut: reports)')
    parser.add_argument('--dashboard', action='store_true',
                       help='Générer le tableau de bord HTML')
    
    args = parser.parse_args()
    
    print(f"{Colors.BOLD}{Colors.CYAN}")
    print("=" * 80)
    print("  PLATEFORME SOC - DÉTECTION D'ATTAQUES & RÉPONSE AUTOMATISÉE")
    print("  Blue Team / Security Operations Center")
    print("=" * 80)
    print(f"{Colors.RESET}\n")
    
    # Charge la configuration
    config = load_config(args.config)
    
    # Parse les fichiers de log en argument
    if args.log_file:
        log_files = {}
        for log_entry in args.log_file:
            if ':' in log_entry:
                log_type, filepath = log_entry.split(':', 1)
                log_files[log_type] = filepath
        if log_files:
            config['log_files'] = log_files
    
    if args.monitor:
        print(f"{Colors.CYAN}[*] Mode monitoring activé (intervalle: {args.interval}s){Colors.RESET}\n")
        
        while True:
            try:
                # Collecte
                collector = LogCollector(config['log_files'])
                events = collector.collect_all()
                
                if not events:
                    print(f"{Colors.YELLOW}[!] Aucun événement collecté{Colors.RESET}\n")
                    time.sleep(args.interval)
                    continue
                
                # Détection
                detector = AttackDetector()
                attacks = detector.detect_all(events)
                
                # Corrélation
                correlator = CorrelationEngine()
                correlation_results = correlator.correlate_and_score(attacks)
                
                # Alerting
                alert_manager = AlertManager(config)
                incidents = correlation_results.get('time_correlated', [])
                alert_manager.send_alerts_for_incidents(incidents)
                
                # Dashboard si demandé
                if args.dashboard:
                    dashboard = SecurityDashboard(args.output_dir)
                    stats = dashboard.generate_statistics(correlation_results, events)
                    dashboard.generate_dashboard(stats, correlation_results)
                
                print(f"{Colors.GREEN}[+] Cycle de monitoring terminé. Attente {args.interval}s...{Colors.RESET}\n")
                time.sleep(args.interval)
            
            except KeyboardInterrupt:
                print(f"\n{Colors.YELLOW}[!] Monitoring interrompu par l'utilisateur{Colors.RESET}")
                break
            except Exception as e:
                print(f"{Colors.RED}[!] Erreur dans le cycle de monitoring: {e}{Colors.RESET}\n")
                time.sleep(args.interval)
    
    else:
        # Mode one-shot
        # Collecte
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}")
        print(f"{Colors.BOLD}PHASE 1: COLLECTE DE LOGS{Colors.RESET}")
        print(f"{Colors.CYAN}{'='*80}{Colors.RESET}\n")
        
        collector = LogCollector(config['log_files'])
        events = collector.collect_all()
        
        if not events:
            print(f"{Colors.YELLOW}[!] Aucun événement collecté. Vérifiez les fichiers de log.{Colors.RESET}")
            sys.exit(1)
        
        print(f"{Colors.GREEN}[+] Total: {len(events)} événement(s) collecté(s){Colors.RESET}\n")
        
        # Détection
        detector = AttackDetector()
        attacks = detector.detect_all(events)
        
        if not attacks:
            print(f"{Colors.GREEN}[+] Aucune attaque détectée{Colors.RESET}\n")
        else:
            print(f"{Colors.RED}[!] {len(attacks)} attaque(s) détectée(s){Colors.RESET}\n")
        
        # Corrélation
        correlator = CorrelationEngine()
        correlation_results = correlator.correlate_and_score(attacks)
        
        # Alerting
        alert_manager = AlertManager(config)
        incidents = correlation_results.get('time_correlated', [])
        if incidents:
            alert_manager.send_alerts_for_incidents(incidents)
        else:
            print(f"{Colors.GREEN}[+] Aucun incident nécessitant une alerte{Colors.RESET}\n")
        
        # Dashboard
        if args.dashboard or True:  # Génère toujours le dashboard par défaut
            print(f"{Colors.CYAN}{'='*80}{Colors.RESET}")
            print(f"{Colors.BOLD}GÉNÉRATION DU TABLEAU DE BORD{Colors.RESET}")
            print(f"{Colors.CYAN}{'='*80}{Colors.RESET}\n")
            
            dashboard = SecurityDashboard(args.output_dir)
            stats = dashboard.generate_statistics(correlation_results, events)
            
            html_file = dashboard.generate_dashboard(stats, correlation_results)
            json_file = dashboard.generate_json_report(stats, correlation_results)
            
            print(f"{Colors.GREEN}[+] Dashboard HTML généré: {html_file}{Colors.RESET}")
            print(f"{Colors.GREEN}[+] Rapport JSON généré: {json_file}{Colors.RESET}\n")
        
        print(f"{Colors.BOLD}{Colors.GREEN}[+] Analyse terminée avec succès!{Colors.RESET}\n")

if __name__ == '__main__':
    main()

