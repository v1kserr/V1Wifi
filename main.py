import time

print("""
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝
""")

print("""
1. Создать фейковые сети
2. Отключение всех устройств от Wi-Fi
3. Сканирование Wi-Fi сетей
4. Включение/Выключение режим мониторинга
0. Выход
""")


num = int(input("Выберите пункт: "))

if num == 1:
    import V1Wifi_Spammer.V1Wifi_Spammer
elif num == 2:
    import V1Wifi_DeauthAtack.V1Wifi_DeauthAttack
elif num == 3:
    import V1Wifi_Scanner.V1Wifi_Scanner
elif num == 4:
    import V1Wifi_Monitor.V1Wifi_Monitor
elif num == 0:
    print("Выход из программы...")
    time.sleep(1)
    exit()