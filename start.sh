#!/bin/bash
# ════════════════════════════════════════
#  PhishEye — Скрипт автоматической установки
#  Kali Linux / Debian / Ubuntu
# ════════════════════════════════════════

set -e

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗███████╗██╗   ██╗███████╗"
echo "  ██╔══██╗██║  ██║██║██╔════╝██║  ██║██╔════╝╚██╗ ██╔╝██╔════╝"
echo "  ██████╔╝███████║██║███████╗███████║█████╗   ╚████╔╝ █████╗  "
echo "  ██╔═══╝ ██╔══██║██║╚════██║██╔══██║██╔══╝    ╚██╔╝  ██╔══╝  "
echo "  ██║     ██║  ██║██║███████║██║  ██║███████╗   ██║   ███████╗"
echo "  ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝"
echo -e "${NC}"
echo -e "${YELLOW}  Детектор фишинговых сайтов${NC}"
echo ""

# 1. Установка зависимостей
echo -e "${GREEN}[1/4] Установка Python-зависимостей...${NC}"
pip install -r requirements.txt --break-system-packages 2>/dev/null || pip install -r requirements.txt

# 2. Миграции
echo -e "${GREEN}[2/4] Применение миграций базы данных...${NC}"
python manage.py makemigrations
python manage.py migrate

# 3. Статические файлы
echo -e "${GREEN}[3/4] Сборка статических файлов...${NC}"
python manage.py collectstatic --noinput 2>/dev/null || true

# 4. Запуск
echo -e "${GREEN}[4/4] Запуск сервера...${NC}"
echo ""
echo -e "${CYAN}  ✓ PhishEye запущен!${NC}"
echo -e "${CYAN}  ✓ Открывайте: http://127.0.0.1:8000${NC}"
echo ""
python manage.py runserver 0.0.0.0:8000
