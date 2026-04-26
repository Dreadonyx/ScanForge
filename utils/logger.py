from colorama import Fore, Style, init

init(autoreset=True)


class Logger:
    def info(self, msg):
        print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {msg}")

    def success(self, msg):
        print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {msg}")

    def vuln(self, msg):
        print(f"{Fore.RED}[VULN]{Style.RESET_ALL} {msg}")

    def warning(self, msg):
        print(f"{Fore.YELLOW}[!]{Style.RESET_ALL} {msg}")

    def error(self, msg):
        print(f"{Fore.RED}[-]{Style.RESET_ALL} {msg}")

    def debug(self, msg):
        print(f"{Fore.MAGENTA}[DEBUG]{Style.RESET_ALL} {msg}")
