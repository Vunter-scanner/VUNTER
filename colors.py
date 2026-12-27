from colorama import Fore, Style, init as _colorama_init

_colorama_init(autoreset=False)

VULN = Fore.GREEN + Style.BRIGHT
WARN = Fore.YELLOW
ERROR = Fore.RED
INFO = Fore.CYAN
RESET = Style.RESET_ALL

BANNER = Fore.MAGENTA + Style.BRIGHT
ADDR = Fore.BLUE + Style.BRIGHT
LABEL = Style.BRIGHT

COLOR_GREEN = VULN
COLOR_RED = ERROR
COLOR_YELLOW = WARN
COLOR_CYAN = INFO


def vuln(text):
    return f"{VULN}{text}{RESET}"


def warn(text):
    return f"{WARN}{text}{RESET}"


def err(text):
    return f"{ERROR}{text}{RESET}"


def info(text):
    return f"{INFO}{text}{RESET}"


def addr(text):
    return f"{ADDR}{text}{RESET}"


def label(text):
    return f"{LABEL}{text}{RESET}"


def banner(title, width=70, char='─'):
    inner = f" {title} "
    pad = max(width - len(inner) - 2, 4)
    left = pad // 2
    right = pad - left
    line = f"{char * left}[{inner}]{char * right}"
    return f"{BANNER}{line}{RESET}"
