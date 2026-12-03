import psutil


def get_process_name(pid):
    """PID se process ka naam nikalta hai"""
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Unknown"