import time
import runpy

print("""
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝
""")

while True:
    print("""
1. Создать фейковые сети
2. Отключение всех устройств от Wi-Fi
3. Сканирование Wi-Fi сетей
4. Включение/Выключение режим мониторинга
0. Выход
""")

    choice = input("Выберите пункт: ").strip()

    if choice == "1":
        runpy.run_module("V1Wifi_Spammer.V1Wifi_Spammer", run_name="__main__")
    elif choice == "2":
        runpy.run_module("V1Wifi_Deauth.V1Wifi_Deauth", run_name="__main__")
    elif choice == "3":
        runpy.run_module("V1Wifi_Scanner.V1Wifi_Scanner", run_name="__main__")
    elif choice == "4":
        runpy.run_module("V1Wifi_Monitor.V1Wifi_Monitor", run_name="__main__")
    elif choice == "0":
        print("Выход из программы...")
        time.sleep(1)
        break
    else:
        print("Неверный пункт меню.")