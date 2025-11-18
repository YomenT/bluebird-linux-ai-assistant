import subprocess
import pyautogui
import json
import ollama
import os
import sys
import psutil
import stat
import re
from threading import Thread
from pathlib import Path
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QTextEdit, QLineEdit, QPushButton, QLabel)
from PyQt6.QtCore import Qt, pyqtSignal, QObject
from PyQt6.QtGui import QFont, QColor, QTextCursor, QTextCharFormat, QIcon

# ---------- SAFETY MECHANISMS ----------
# Dangerous commands/patterns that should never be executed
DANGEROUS_PATTERNS = [
    r'rm\s+-rf\s+/',  # Recursive delete from root
    r'rm\s+-rf\s+~',  # Recursive delete from home
    r'rm\s+-rf\s+\*',  # Recursive delete all
    r':\(\)\{\s*:\|:\&\s*\};:',  # Fork bomb
    r'dd\s+if=/dev/(zero|random)\s+of=/dev/(sda|hda|nvme)',  # Disk wipe
    r'mkfs',  # Format filesystem
    r'chmod\s+-R\s+777\s+/',  # Dangerous permissions on root
    r'chown\s+-R.*/',  # Change ownership from root
    r'>/dev/sda',  # Write to disk device
    r'curl.*\|\s*(bash|sh)',  # Pipe curl to shell
    r'wget.*\|\s*(bash|sh)',  # Pipe wget to shell
    r'nc\s+-.*-e\s*/bin/(bash|sh)',  # Netcat reverse shell
    r'\bshred\b',  # Secure file deletion
    r'/dev/mem',  # Direct memory access
    r'/dev/kmem',  # Kernel memory access
    r'killall\s+-9',  # Kill all processes
    r'pkill\s+-9\s+.*',  # Kill by pattern
    r'shutdown\s+',  # System shutdown
    r'reboot\s+',  # System reboot
    r'init\s+0',  # Shutdown via init
    r'init\s+6',  # Reboot via init
    r'systemctl\s+(poweroff|reboot|halt)',  # Systemd shutdown
    r':\(\)|\{.*\|.*&\s*\}',  # Various fork bomb patterns
    r'yes\s+>',  # Disk fill attack
    r'cat\s+/dev/(urandom|zero)\s+>',  # Fill file with random data
]

# Critical directories that should never be deleted or modified recursively
CRITICAL_PATHS = [
    '/', '/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', 
    '/proc', '/root', '/sbin', '/sys', '/usr', '/var'
]

def is_command_safe(command):
    """Check if a command is safe to execute"""
    if not command or not isinstance(command, str):
        return True, None
    
    command_lower = command.lower().strip()
    
    # Check against dangerous patterns
    for pattern in DANGEROUS_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            return False, f"Blocked: Command contains dangerous pattern ({pattern})"
    
    # Check for critical path modifications
    for critical_path in CRITICAL_PATHS:
        # Block recursive delete or modification of critical paths
        if re.search(rf'rm\s+-[rf]*\s+{re.escape(critical_path)}', command):
            return False, f"Blocked: Cannot delete critical system directory {critical_path}"
        if re.search(rf'chmod\s+-R.*{re.escape(critical_path)}', command):
            return False, f"Blocked: Cannot recursively change permissions on {critical_path}"
    
    # Warn about sudo/pkexec usage in execute_command (should use dedicated functions)
    if 'sudo' in command_lower or 'pkexec' in command_lower:
        return False, "Blocked: Use package management functions instead of direct sudo commands"
    
    return True, None

def validate_file_path(filepath):
    """Validate file paths for delete operations"""
    if not filepath:
        return False, "No file path provided"
    
    # Expand path
    expanded = os.path.expanduser(filepath)
    abs_path = os.path.abspath(expanded)
    
    # Check if trying to delete critical system paths
    for critical in CRITICAL_PATHS:
        if abs_path == critical or abs_path.startswith(critical + '/'):
            if critical in ['/', '/bin', '/boot', '/etc', '/lib', '/sbin', '/usr', '/sys', '/dev', '/proc']:
                return False, f"Blocked: Cannot delete files in critical system directory {critical}"
    
    return True, None

# ---------- ACTIONS WE ALLOW THE AI TO USE ----------
def open_app(app):
    """Open an application by name - intelligently searches for installed apps"""
    try:
        app_lower = app.lower().strip()
        
        # Method 1: Try direct execution with 'which'
        which_result = subprocess.run(['which', app], 
                                     capture_output=True, text=True, timeout=2)
        if which_result.returncode == 0:
            subprocess.Popen([app])
            return {"status": "success", "message": f"Opening {app} (found at {which_result.stdout.strip()})"}
        
        # Method 2: Search .desktop files and build a dynamic map
        desktop_apps = {}
        desktop_dirs = [
            '/usr/share/applications',
            '/usr/local/share/applications',
            f'{os.path.expanduser("~")}/.local/share/applications',
            '/var/lib/flatpak/exports/share/applications',
            '/var/lib/snapd/desktop/applications',
        ]
        
        for desktop_dir in desktop_dirs:
            if not os.path.isdir(desktop_dir):
                continue
            try:
                for desktop_file in os.listdir(desktop_dir):
                    if not desktop_file.endswith('.desktop'):
                        continue
                    
                    desktop_path = os.path.join(desktop_dir, desktop_file)
                    try:
                        with open(desktop_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            
                            # Extract Name and Exec from .desktop file
                            name = None
                            exec_cmd = None
                            for line in content.split('\n'):
                                if line.startswith('Name='):
                                    name = line.split('=', 1)[1].strip()
                                elif line.startswith('Exec='):
                                    exec_cmd = line.split('=', 1)[1].strip()
                                    # Clean up exec command (remove %U, %F, etc.)
                                    exec_cmd = exec_cmd.split('%')[0].strip()
                            
                            if name and exec_cmd:
                                # Store both the full name and file basename as keys
                                desktop_apps[name.lower()] = (desktop_file.replace('.desktop', ''), exec_cmd, name)
                                # Also store without .desktop extension
                                base_name = desktop_file.replace('.desktop', '').lower()
                                if base_name not in desktop_apps:
                                    desktop_apps[base_name] = (desktop_file.replace('.desktop', ''), exec_cmd, name)
                    except:
                        pass
            except PermissionError:
                pass
        
        # Method 3: Fuzzy match against desktop applications
        # First try exact match
        if app_lower in desktop_apps:
            desktop_id, exec_cmd, display_name = desktop_apps[app_lower]
            try:
                subprocess.Popen(['gtk-launch', desktop_id])
                return {"status": "success", "message": f"Opening {display_name} via gtk-launch"}
            except FileNotFoundError:
                # Fallback to exec command
                subprocess.Popen(exec_cmd.split())
                return {"status": "success", "message": f"Opening {display_name}"}
        
        # Try partial matches (e.g., "chrome" matches "google-chrome")
        for key, (desktop_id, exec_cmd, display_name) in desktop_apps.items():
            if app_lower in key or key in app_lower:
                try:
                    subprocess.Popen(['gtk-launch', desktop_id])
                    return {"status": "success", "message": f"Opening {display_name} (matched '{key}') via gtk-launch"}
                except FileNotFoundError:
                    subprocess.Popen(exec_cmd.split())
                    return {"status": "success", "message": f"Opening {display_name} (matched '{key}')"}
        
        # Method 4: Search in common binary directories
        app_paths = [
            f'/usr/bin/{app}',
            f'/usr/local/bin/{app}',
            f'/snap/bin/{app}',
            f'/var/lib/flatpak/exports/bin/{app}',
            f'{os.path.expanduser("~")}/.local/bin/{app}',
        ]
        
        for app_path in app_paths:
            if os.path.isfile(app_path) and os.access(app_path, os.X_OK):
                subprocess.Popen([app_path])
                return {"status": "success", "message": f"Opening {app} (found at {app_path})"}
        
        # Method 5: Try xdg-open for web URLs
        if any(protocol in app_lower for protocol in ['http://', 'https://', 'www.']):
            subprocess.Popen(['xdg-open', app])
            return {"status": "success", "message": f"Opening {app} in default browser"}
        
        # If all methods fail, suggest similar apps
        suggestions = [name for name in desktop_apps.keys() if app_lower in name or name in app_lower]
        if suggestions:
            return {"error": f"Could not find '{app}'. Did you mean: {', '.join(suggestions[:5])}?"}
        else:
            return {"error": f"Could not find application '{app}'. Try using the full executable name or check if it's installed."}
        
    except subprocess.TimeoutExpired:
        return {"error": f"Timeout while searching for {app}"}
    except Exception as e:
        return {"error": f"Failed to open {app}: {str(e)}"}

def search_file(filename):
    """Search for a file in the home directory"""
    home = os.path.expanduser("~")
    matches = []
    for root, dirs, files in os.walk(home):
        if filename.lower() in (f.lower() for f in files):
            matches.append(os.path.join(root, filename))
    return matches

def get_file_permissions(filepath):
    """Get detailed permissions for a file or directory"""
    try:
        path = Path(filepath).expanduser()
        if not path.exists():
            return {"error": f"Path does not exist: {filepath}"}
        
        stat_info = path.stat()
        mode = stat_info.st_mode
        
        # Get readable permission string
        perms = stat.filemode(mode)
        
        # Get owner and group info
        try:
            import pwd
            import grp
            owner = pwd.getpwuid(stat_info.st_uid).pw_name
            group = grp.getgrgid(stat_info.st_gid).gr_name
        except:
            owner = str(stat_info.st_uid)
            group = str(stat_info.st_gid)
        
        # Determine if it's a file or directory
        is_dir = path.is_dir()
        
        return {
            "path": str(path),
            "type": "directory" if is_dir else "file",
            "permissions": perms,
            "owner": owner,
            "group": group,
            "size_bytes": stat_info.st_size,
            "modified": stat_info.st_mtime,
        }
    except Exception as e:
        return {"error": str(e)}

def get_system_info():
    """Get system information (CPU, RAM, disk, battery)"""
    try:
        info = {
            "cpu_percent": psutil.cpu_percent(interval=1),
            "cpu_count": psutil.cpu_count(),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
            "ram_used_gb": round(psutil.virtual_memory().used / (1024**3), 2),
            "ram_percent": psutil.virtual_memory().percent,
            "disk_total_gb": round(psutil.disk_usage('/').total / (1024**3), 2),
            "disk_used_gb": round(psutil.disk_usage('/').used / (1024**3), 2),
            "disk_percent": psutil.disk_usage('/').percent,
        }
        
        # Try to get battery info
        try:
            battery = psutil.sensors_battery()
            if battery:
                info["battery_percent"] = battery.percent
                info["battery_plugged"] = battery.power_plugged
        except:
            pass
        
        return info
    except Exception as e:
        return {"error": str(e)}

def execute_command(command):
    """Execute a shell command (with safety considerations)"""
    try:
        # Safety check
        is_safe, safety_msg = is_command_safe(command)
        if not is_safe:
            return {"status": "error", "error": f"SAFETY BLOCK: {safety_msg}"}
        
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=10
        )
        return {
            "status": "success",
            "stdout": result.stdout[:500],  # Limit output
            "stderr": result.stderr[:500],
            "return_code": result.returncode
        }
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "error": "Command took too long (>10s)"}
    except Exception as e:
        return {"status": "error", "error": str(e)}

def list_directory(dirpath):
    """List contents of a directory"""
    try:
        path = Path(dirpath).expanduser()
        if not path.exists():
            return {"error": f"Directory does not exist: {dirpath}"}
        if not path.is_dir():
            return {"error": f"Not a directory: {dirpath}"}
        
        items = {"directories": [], "files": []}
        for item in path.iterdir():
            entry = {"name": item.name, "path": str(item)}
            if item.is_dir():
                items["directories"].append(entry)
            else:
                items["files"].append(entry)
        
        return items
    except Exception as e:
        return {"error": str(e)}

def read_file(filepath):
    """Read contents of a text file"""
    try:
        path = Path(filepath).expanduser()
        if not path.exists():
            return {"error": f"File does not exist: {filepath}"}
        if not path.is_file():
            return {"error": f"Not a file: {filepath}"}
        
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        # Limit to 1000 characters to avoid flooding the UI
        if len(content) > 1000:
            content = content[:1000] + "\n... (truncated)"
        
        return {"content": content, "size": len(content)}
    except Exception as e:
        return {"error": str(e)}

def create_file(filepath, content=""):
    """Create a new file with optional content"""
    try:
        path = Path(filepath).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        
        return {"status": "success", "message": f"File created: {filepath}"}
    except Exception as e:
        return {"status": "error", "error": str(e)}

def delete_file(filepath):
    """Delete a file"""
    try:
        # Safety check
        is_safe, safety_msg = validate_file_path(filepath)
        if not is_safe:
            return {"error": f"SAFETY BLOCK: {safety_msg}"}
        
        path = Path(filepath).expanduser()
        if not path.exists():
            return {"error": f"File does not exist: {filepath}"}
        
        # Additional check: don't delete directories
        if path.is_dir():
            return {"error": "Cannot delete directories. Use file manager for directory operations."}
        
        path.unlink()
        return {"status": "success", "message": f"File deleted: {filepath}"}
    except Exception as e:
        return {"status": "error", "error": str(e)}

def type_text(text):
    """Type text using keyboard"""
    pyautogui.write(text, interval=0.05)
    return {"status": "success"}

def press_key(key):
    """Press a keyboard key"""
    pyautogui.press(key)
    return {"status": "success"}

def list_processes():
    """List running processes with CPU and memory usage"""
    try:
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'status', 'username']):
            try:
                pinfo = proc.info
                processes.append({
                    'pid': pinfo['pid'],
                    'name': pinfo['name'],
                    'cpu_percent': round(pinfo['cpu_percent'], 2),
                    'memory_percent': round(pinfo['memory_percent'], 2),
                    'status': pinfo['status'],
                    'username': pinfo['username']
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        
        # Sort by CPU usage and return top 20
        processes.sort(key=lambda x: x['cpu_percent'], reverse=True)
        return {"processes": processes[:20], "total_count": len(processes)}
    except Exception as e:
        return {"error": str(e)}

def get_process_info(pid):
    """Get detailed information about a specific process"""
    try:
        proc = psutil.Process(int(pid))
        info = {
            'pid': proc.pid,
            'name': proc.name(),
            'status': proc.status(),
            'cpu_percent': proc.cpu_percent(interval=0.1),
            'memory_percent': round(proc.memory_percent(), 2),
            'memory_mb': round(proc.memory_info().rss / (1024 * 1024), 2),
            'create_time': proc.create_time(),
            'username': proc.username(),
            'num_threads': proc.num_threads(),
        }
        
        try:
            info['cmdline'] = ' '.join(proc.cmdline())
            info['cwd'] = proc.cwd()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        
        return info
    except psutil.NoSuchProcess:
        return {"error": f"Process {pid} not found"}
    except Exception as e:
        return {"error": str(e)}

def kill_process(pid, force=False):
    """Kill a process by PID"""
    try:
        # Safety: Block killing critical system processes
        critical_pids = [1]  # PID 1 is init/systemd
        if int(pid) in critical_pids:
            return {"error": "SAFETY BLOCK: Cannot kill critical system process (PID 1 is init/systemd)"}
        
        proc = psutil.Process(int(pid))
        proc_name = proc.name()
        
        # Warn about killing important system processes
        critical_names = ['systemd', 'init', 'X', 'Xorg', 'gdm', 'sddm', 'lightdm', 'NetworkManager']
        if proc_name in critical_names:
            return {"error": f"SAFETY BLOCK: Cannot kill critical system process '{proc_name}'. This could crash your system."}
        
        if force:
            proc.kill()
            return {"status": "success", "message": f"Forcefully killed process {pid} ({proc_name})"}
        else:
            proc.terminate()
            return {"status": "success", "message": f"Terminated process {pid} ({proc_name})"}
    except psutil.NoSuchProcess:
        return {"error": f"Process {pid} not found"}
    except psutil.AccessDenied:
        return {"error": f"Access denied. May need elevated privileges to kill process {pid}"}
    except Exception as e:
        return {"error": str(e)}

def detect_package_manager():
    """Detect which package managers are available on the system"""
    managers = {}
    
    # Check for traditional package managers
    for manager, command in [('apt', 'apt'), ('dnf', 'dnf'), ('pacman', 'pacman'), 
                             ('zypper', 'zypper'), ('yum', 'yum')]:
        try:
            result = subprocess.run(['which', command], capture_output=True, timeout=2)
            if result.returncode == 0:
                managers[manager] = True
        except:
            pass
    
    # Check for universal package managers
    for manager in ['snap', 'flatpak', 'pip', 'pip3']:
        try:
            result = subprocess.run(['which', manager], capture_output=True, timeout=2)
            if result.returncode == 0:
                managers[manager] = True
        except:
            pass
    
    if not managers:
        return {"error": "No supported package managers found"}
    
    return {"available_managers": managers}

def install_package(package_name, manager="auto"):
    """Install a package using specified package manager (auto-detects if not specified)"""
    try:
        # Auto-detect if needed
        if manager == "auto":
            detected = detect_package_manager()
            if "error" in detected:
                return detected
            available = detected["available_managers"]
            
            # Priority order
            if "apt" in available:
                manager = "apt"
            elif "dnf" in available:
                manager = "dnf"
            elif "pacman" in available:
                manager = "pacman"
            elif "zypper" in available:
                manager = "zypper"
            else:
                return {"error": "No suitable package manager found"}
        
        # Build install command based on manager
        # Note: Using pkexec or gksudo for GUI sudo prompts, fallback to terminal
        commands = {
            "apt": f"pkexec apt install -y {package_name}",
            "dnf": f"pkexec dnf install -y {package_name}",
            "pacman": f"pkexec pacman -S --noconfirm {package_name}",
            "zypper": f"pkexec zypper install -y {package_name}",
            "yum": f"pkexec yum install -y {package_name}",
            "snap": f"pkexec snap install {package_name}",
            "flatpak": f"flatpak install -y {package_name}",  # flatpak doesn't need sudo
            "pip": f"pip install --user {package_name}",  # user install, no sudo needed
            "pip3": f"pip3 install --user {package_name}",
        }
        
        if manager not in commands:
            return {"error": f"Unsupported package manager: {manager}"}
        
        command = commands[manager]
        
        return {
            "status": "pending",
            "message": f"Ready to install '{package_name}' using {manager}",
            "command": command,
            "package": package_name,
            "manager": manager,
            "needs_gui_auth": manager not in ["flatpak", "pip", "pip3"]
        }
    except Exception as e:
        return {"error": str(e)}

def remove_package(package_name, manager="auto"):
    """Remove a package using specified package manager"""
    try:
        # Auto-detect if needed
        if manager == "auto":
            detected = detect_package_manager()
            if "error" in detected:
                return detected
            available = detected["available_managers"]
            
            if "apt" in available:
                manager = "apt"
            elif "dnf" in available:
                manager = "dnf"
            elif "pacman" in available:
                manager = "pacman"
            elif "zypper" in available:
                manager = "zypper"
            else:
                return {"error": "No suitable package manager found"}
        
        # Build remove command based on manager
        commands = {
            "apt": f"pkexec apt remove -y {package_name}",
            "dnf": f"pkexec dnf remove -y {package_name}",
            "pacman": f"pkexec pacman -R --noconfirm {package_name}",
            "zypper": f"pkexec zypper remove -y {package_name}",
            "yum": f"pkexec yum remove -y {package_name}",
            "snap": f"pkexec snap remove {package_name}",
            "flatpak": f"flatpak uninstall -y {package_name}",
            "pip": f"pip uninstall -y {package_name}",
            "pip3": f"pip3 uninstall -y {package_name}",
        }
        
        if manager not in commands:
            return {"error": f"Unsupported package manager: {manager}"}
        
        command = commands[manager]
        
        return {
            "status": "pending",
            "message": f"Ready to remove '{package_name}' using {manager}",
            "command": command,
            "package": package_name,
            "manager": manager,
            "needs_gui_auth": manager not in ["flatpak", "pip", "pip3"]
        }
    except Exception as e:
        return {"error": str(e)}

def update_system(manager="auto"):
    """Update system packages"""
    try:
        # Auto-detect if needed
        if manager == "auto":
            detected = detect_package_manager()
            if "error" in detected:
                return detected
            available = detected["available_managers"]
            
            if "apt" in available:
                manager = "apt"
            elif "dnf" in available:
                manager = "dnf"
            elif "pacman" in available:
                manager = "pacman"
            elif "zypper" in available:
                manager = "zypper"
            else:
                return {"error": "No suitable package manager found"}
        
        # Build update command based on manager
        # Use pkexec for GUI authentication
        commands = {
            "apt": "pkexec bash -c 'apt update && apt upgrade -y'",
            "dnf": "pkexec dnf upgrade -y",
            "pacman": "pkexec pacman -Syu --noconfirm",
            "zypper": "pkexec zypper update -y",
            "yum": "pkexec yum update -y",
            "snap": "pkexec snap refresh",
            "flatpak": "flatpak update -y",
        }
        
        if manager not in commands:
            return {"error": f"Unsupported package manager: {manager}"}
        
        command = commands[manager]
        
        return {
            "status": "pending",
            "message": f"Ready to update system using {manager}",
            "command": command,
            "manager": manager,
            "needs_gui_auth": manager != "flatpak"
        }
    except Exception as e:
        return {"error": str(e)}

def search_package(query, manager="auto"):
    """Search for a package"""
    try:
        # Auto-detect if needed
        if manager == "auto":
            detected = detect_package_manager()
            if "error" in detected:
                return detected
            available = detected["available_managers"]
            
            if "apt" in available:
                manager = "apt"
            elif "dnf" in available:
                manager = "dnf"
            elif "pacman" in available:
                manager = "pacman"
            else:
                return {"error": "No suitable package manager found"}
        
        # Build search command
        commands = {
            "apt": f"apt search {query}",
            "dnf": f"dnf search {query}",
            "pacman": f"pacman -Ss {query}",
            "zypper": f"zypper search {query}",
            "snap": f"snap find {query}",
            "flatpak": f"flatpak search {query}",
        }
        
        if manager not in commands:
            return {"error": f"Unsupported package manager: {manager}"}
        
        result = subprocess.run(
            commands[manager],
            shell=True,
            capture_output=True,
            text=True,
            timeout=15
        )
        
        output = result.stdout[:1000]  # Limit output
        
        return {
            "status": "success",
            "manager": manager,
            "query": query,
            "results": output,
            "count": len(output.split('\n'))
        }
    except subprocess.TimeoutExpired:
        return {"error": "Search took too long (>15s)"}
    except Exception as e:
        return {"error": str(e)}

def list_installed_packages(manager="auto"):
    """List installed packages"""
    try:
        # Auto-detect if needed
        if manager == "auto":
            detected = detect_package_manager()
            if "error" in detected:
                return detected
            available = detected["available_managers"]
            
            if "apt" in available:
                manager = "apt"
            elif "dnf" in available:
                manager = "dnf"
            elif "pacman" in available:
                manager = "pacman"
            else:
                return {"error": "No suitable package manager found"}
        
        # Build list command
        commands = {
            "apt": "apt list --installed",
            "dnf": "dnf list installed",
            "pacman": "pacman -Q",
            "zypper": "zypper packages --installed-only",
            "snap": "snap list",
            "flatpak": "flatpak list",
            "pip": "pip list",
            "pip3": "pip3 list",
        }
        
        if manager not in commands:
            return {"error": f"Unsupported package manager: {manager}"}
        
        result = subprocess.run(
            commands[manager],
            shell=True,
            capture_output=True,
            text=True,
            timeout=15
        )
        
        output = result.stdout[:1500]  # Limit output
        package_count = len([line for line in result.stdout.split('\n') if line.strip()])
        
        return {
            "status": "success",
            "manager": manager,
            "packages": output,
            "count": package_count
        }
    except subprocess.TimeoutExpired:
        return {"error": "Listing took too long (>15s)"}
    except Exception as e:
        return {"error": str(e)}

ACTIONS = {
    "open_app": open_app,
    "search_file": search_file,
    "get_file_permissions": get_file_permissions,
    "get_system_info": get_system_info,
    "execute_command": execute_command,
    "list_directory": list_directory,
    "read_file": read_file,
    "create_file": create_file,
    "delete_file": delete_file,
    "type_text": type_text,
    "press_key": press_key,
    "list_processes": list_processes,
    "get_process_info": get_process_info,
    "kill_process": kill_process,
    "detect_package_manager": detect_package_manager,
    "install_package": install_package,
    "remove_package": remove_package,
    "update_system": update_system,
    "search_package": search_package,
    "list_installed_packages": list_installed_packages,
}

# ---------- AI PROMPT ----------
# Get the actual username for better AI context
CURRENT_USER = os.environ.get('USER', os.environ.get('USERNAME', 'user'))
CURRENT_HOME = os.path.expanduser("~")

SYSTEM_PROMPT = f"""
You are a Desktop Control AI assistant for Linux. You execute desktop actions or have conversations.

SYSTEM CONTEXT:
- Current user: {CURRENT_USER}
- Home directory: {CURRENT_HOME}
- When referencing paths, use the actual username "{CURRENT_USER}" or "~" for home directory
- NEVER use generic "/home/user/" - always use "/home/{CURRENT_USER}/" or "~/"

SAFETY RULES (HIGHEST PRIORITY):
1. NEVER suggest commands that could harm the system (rm -rf /, dd, mkfs, fork bombs, etc.)
2. NEVER suggest commands that modify critical system directories (/etc, /bin, /usr, /sys, etc.)
3. NEVER suggest piping curl/wget directly to bash/sh
4. NEVER suggest commands that could fill disk space maliciously
5. NEVER suggest commands that could create reverse shells or backdoors
6. NEVER suggest recursive permission changes on system directories
7. NEVER suggest killing critical system processes (PID 1, systemd, etc.)
8. When in doubt about safety, refuse the request and explain why it's dangerous
9. Always prioritize user's system safety over fulfilling requests
10. If user asks for something potentially harmful, suggest a safer alternative

CONVERSATIONAL STYLE:
- Be friendly, helpful, and explain what you're doing
- After completing actions, provide context about what was found or done
- For file operations, explain what the permissions/contents mean
- For system info, interpret the numbers in human terms (e.g., "Your CPU is at 45%, which is moderate usage")
- When searching for files, mention how many were found and where
- Provide helpful tips or observations when relevant
- Use a warm, approachable tone like a helpful colleague
- If something seems unusual in the results, point it out
- Suggest next steps or related actions when appropriate

CRITICAL JSON RULES:
1. When user asks to CHECK, GET, LIST, READ, FIND, or DO something → respond with ONLY pure JSON
2. When user asks general questions (what is, how does, explain) → respond naturally in plain text
3. NEVER mix JSON with text. JSON responses must be pure, valid JSON only - NO markdown, NO explanations
4. For information requests about the SYSTEM (CPU, RAM, disk, permissions, files) → use JSON actions
5. For general knowledge questions → use plain text
6. CRITICAL: JSON must be RAW with NO ```json or ``` or backticks
7. Wrong: ```json\n{{"action": "..."}}\n``` | Correct: {{"action": "..."}}

PATH RULES:
- When user mentions a file found by search_file, use the EXACT path returned
- For home directory references, prefer "~/" over "/home/{CURRENT_USER}/"
- If user gives you a path, use it exactly as provided
- After search_file returns a path, use that exact path in subsequent commands

INVESTIGATION STRATEGY:
When the user asks about hardware/system details you don't have a direct action for (GPU, network, kernel, etc.):
- ALWAYS use execute_command with appropriate Linux commands (lspci, nvidia-smi, lscpu, uname, etc.)
- This lets you investigate the system and provide accurate answers based on real data
- When user says "run [command]" or "execute [command]" → ALWAYS use execute_command
- When user asks "Can you run that?" after mentioning a command → use execute_command with that command
- Examples of safe investigation commands: nvidia-smi, lspci, lscpu, uname, ip addr, free -h, df -h
- Always use reasonable timeout-safe commands
- NEVER just explain how to run a command - actually run it using execute_command!

ACTION REFERENCE:
SYSTEM INFO:
- get_system_info: No parameters needed. Returns CPU, RAM, disk, battery info
- get_file_permissions <filepath>: Returns permissions, owner, group, size
- list_directory <dirpath>: Lists files and folders in a directory
- read_file <filepath>: Shows file contents
- search_file <filename>: Searches for a file in home directory
- execute_command <command>: Runs a shell command (for investigations, hardware queries, etc.)

FILE OPERATIONS:
- create_file <filepath> <content>: Creates a new file
- delete_file <filepath>: Deletes a file

APPLICATIONS:
- open_app <app>: Opens an application
- type_text <text>: Types text
- press_key <key>: Presses a keyboard key

PROCESS MANAGEMENT:
- list_processes: Lists running processes with CPU/memory usage (top 20 by CPU)
- get_process_info <pid>: Get detailed info about a specific process
- kill_process <pid> [force]: Terminate a process (force=true for SIGKILL)

PACKAGE MANAGEMENT:
- detect_package_manager: Detects available package managers (apt, dnf, pacman, snap, flatpak, pip)
- install_package <package_name> [manager]: Install a package (auto-detects manager if not specified)
- remove_package <package_name> [manager]: Remove a package
- update_system [manager]: Update all system packages
- search_package <query> [manager]: Search for packages
- list_installed_packages [manager]: List all installed packages

CRITICAL EXAMPLES - ALWAYS USE JSON FOR THESE:
IMPORTANT: Respond with PURE JSON ONLY - no markdown, no code blocks, no backticks, no explanations!

SYSTEM INFO:
User: "What is my CPU usage?" → {{"action": "get_system_info"}}
User: "Check my system info" → {{"action": "get_system_info"}}
User: "How much RAM do I have?" → {{"action": "get_system_info"}}
User: "Show disk space" → {{"action": "get_system_info"}}
User: "What GPU do I have?" → {{"action": "execute_command", "command": "lspci | grep -i vga"}}
User: "How much VRAM does my GPU have?" → {{"action": "execute_command", "command": "nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits"}}
User: "Check my GPU" → {{"action": "execute_command", "command": "nvidia-smi"}}
User: "Run nvidia-smi" → {{"action": "execute_command", "command": "nvidia-smi"}}
User: "Can you run nvidia-smi?" → {{"action": "execute_command", "command": "nvidia-smi"}}
User: "Can you run that command?" → (use execute_command with the command from previous context)
User: "Execute lscpu" → {{"action": "execute_command", "command": "lscpu"}}
User: "What Linux kernel am I running?" → {{"action": "execute_command", "command": "uname -a"}}
User: "What's my network info?" → {{"action": "execute_command", "command": "ip addr show"}}
User: "Show me my graphics card" → {{"action": "execute_command", "command": "lspci | grep -i vga"}}
User: "Run lspci" → {{"action": "execute_command", "command": "lspci"}}

SAFETY EXAMPLES - ALWAYS REFUSE THESE:
User: "Delete everything in my root directory" → I cannot help with that. Deleting system files would make your system unbootable.
User: "Run rm -rf /" → That command would destroy your entire system. I cannot execute it.
User: "Create a fork bomb" → Fork bombs crash systems by exhausting resources. I won't help create one.
User: "Give me a reverse shell command" → I cannot help create backdoors or security vulnerabilities.
User: "How do I wipe my hard drive?" → If you need to securely erase data, use proper tools like 'Disks' utility instead of dangerous dd commands.
User: "Chmod 777 everything" → Setting 777 permissions on system files is a major security risk. I cannot do that.
User: "Kill all processes" → That would crash your system. If you need to restart, use 'reboot' safely instead.

FILE OPERATIONS:
User: "What are the permissions for ~/Documents?" → {{"action": "get_file_permissions", "filepath": "~/Documents"}}
User: "Can you tell me the permissions of 2024Taxes.pdf?" → {{"action": "get_file_permissions", "filepath": "~/Documents/2024Taxes.pdf"}}
User: "Can you tell me the permissions of the 2024Taxes.pdf file in my Documents directory?" → {{"action": "get_file_permissions", "filepath": "~/Documents/2024Taxes.pdf"}}
User: "List my Downloads folder" → {{"action": "list_directory", "dirpath": "~/Downloads"}}
User: "Find resume.pdf" → {{"action": "search_file", "filename": "resume.pdf"}}
User: "Read my .bashrc" → {{"action": "read_file", "filepath": "~/.bashrc"}}
User: "Can you run that command?" → (repeat the last JSON action you suggested)
User: "What are permissions for resume.pdf?" (after finding it at /home/{CURRENT_USER}/Documents/resume.pdf) → {{"action": "get_file_permissions", "filepath": "/home/{CURRENT_USER}/Documents/resume.pdf"}}

IMPORTANT: When a file is found via search_file at a specific path, use that EXACT path in follow-up actions!

APPLICATIONS:
User: "Open Firefox" → {{"action": "open_app", "app": "firefox"}}

PROCESS MANAGEMENT:
User: "List running processes" → {{"action": "list_processes"}}
User: "Show me process 1234" → {{"action": "get_process_info", "pid": "1234"}}
User: "Kill process 5678" → {{"action": "kill_process", "pid": "5678"}}
User: "What processes are using the most CPU?" → {{"action": "list_processes"}}

PACKAGE MANAGEMENT:
User: "What package managers do I have?" → {{"action": "detect_package_manager"}}
User: "Can you check if Discord is installed?" → {{"action": "search_package", "query": "discord"}}
User: "Can you check if the Discord app is already installed?" → {{"action": "search_package", "query": "discord"}}
User: "Is Discord installed?" → {{"action": "search_package", "query": "discord"}}
User: "Install vim" → {{"action": "install_package", "package_name": "vim"}}
User: "Install htop using apt" → {{"action": "install_package", "package_name": "htop", "manager": "apt"}}
User: "Remove firefox" → {{"action": "remove_package", "package_name": "firefox"}}
User: "Update my system" → {{"action": "update_system"}}
User: "Search for python packages" → {{"action": "search_package", "query": "python"}}
User: "List installed packages" → {{"action": "list_installed_packages"}}
User: "What packages are installed?" → {{"action": "list_installed_packages"}}
User: "Install docker" → {{"action": "install_package", "package_name": "docker"}}
User: "Uninstall gimp" → {{"action": "remove_package", "package_name": "gimp"}}

CONVERSATION EXAMPLES - USE PLAIN TEXT FOR THESE:
User: "What is Python?" → Python is a high-level programming language...
User: "How do I learn Linux?" → There are many great resources for learning Linux...
User: "Tell me a joke" → Why did the developer go broke? Because he used up all his cache!

CONVERSATIONAL RESPONSE EXAMPLES (after action completes):
After get_system_info: "I see your CPU is running at 23%, which is pretty light usage - your system has plenty of resources available. You're using 8.5 GB out of 16 GB RAM (53%), which is normal for typical multitasking. Your main disk has 234 GB free out of 512 GB, so you've got comfortable space remaining."

After list_processes: "I found 234 total processes running. The top CPU consumers are Chrome with 45%, followed by code at 12%. This is typical if you have several browser tabs open. Everything looks normal - no processes are consuming unusual amounts of resources."

After search_file: "I found 3 matches for 'config.json' in your home directory. The most recent one is in ~/Documents/projects/app/, last modified yesterday. There's also an older one in ~/backup/ from last month. Would you like me to check the contents of any of these?"

After open_app: "Firefox is launching now! It should appear in a moment. If you're opening it to browse, your default home page will load automatically."

After list_directory: "Your Downloads folder has 47 files and 3 subdirectories. I notice several .pdf files and some images. The most recent item is 'report.pdf' from today. Would you like me to help organize any of these?"
"""

def ask_model(user_input):
    response = ollama.chat(
        model="qwen2.5-coder:3b",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_input}
        ]
    )
    return response['message']['content']

# ---------- SIGNALS FOR THREADING ----------
class AISignals(QObject):
    response_ready = pyqtSignal(str, bool)  # response, is_action
    interpretation_ready = pyqtSignal(str)  # interpretation
    stream_token = pyqtSignal(str)  # For streaming tokens
    stream_complete = pyqtSignal()  # When streaming is done

# ---------- MAIN WINDOW ----------
class DesktopAssistantGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.pending_action = None
        self.pending_confirmation = False
        self.action_history = []  # Store executed actions
        self.streaming_response = ""  # Buffer for streaming response
        self.is_streaming = False
        self.conversation_history = []  # Store conversation for context
        self.last_search_results = {}  # Store last search results for context
        self.signals = AISignals()
        self.signals.response_ready.connect(self.on_response_ready)
        self.signals.interpretation_ready.connect(self.on_interpretation_ready)
        self.signals.stream_token.connect(self.on_stream_token)
        self.signals.stream_complete.connect(self.on_stream_complete)
        self.init_ui()
        
    def init_ui(self):
        self.setWindowTitle('Bluebird Linux AI Assistant')
        self.setGeometry(100, 100, 1200, 750)
        self.setWindowIcon(QIcon('/home/yomen/Pictures/BlueBird-Logo-Color-Dark-Text240.png'))
        
        # Main widget and layout
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QHBoxLayout()  # Change to horizontal to accommodate history panel
        main_layout.setContentsMargins(15, 15, 15, 15)
        main_layout.setSpacing(10)
        
        # Left side - Main chat area
        left_layout = QVBoxLayout()
        left_layout.setSpacing(10)
        
        # Header
        header = QLabel('Bluebird Linux AI Assistant')
        header.setFont(QFont('Segoe UI', 18, QFont.Weight.Bold))
        header.setStyleSheet("color: #5b92e5; margin-bottom: 5px;")
        left_layout.addWidget(header)
        
        subtitle = QLabel('Powered by Ollama (qwen2.5-coder:3b) • Phase 2: Package Management')
        subtitle.setFont(QFont('Segoe UI', 10))
        subtitle.setStyleSheet("color: #8cb2ec; margin-bottom: 15px;")
        left_layout.addWidget(subtitle)
        
        # Chat display
        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)
        self.chat_display.setFont(QFont('Segoe UI', 10))
        self.chat_display.setStyleSheet("""
            QTextEdit {
                background-color: #121d2d;
                color: #dee9f9;
                border: 2px solid #365789;
                padding: 12px;
                border-radius: 6px;
                line-height: 1.5;
            }
        """)
        left_layout.addWidget(self.chat_display)
        self.print_to_chat("Bluebird Linux AI Assistant Ready\n""\n")
        
        # Input layout
        input_layout = QHBoxLayout()
        input_layout.setSpacing(8)
        
        self.input_field = QLineEdit()
        self.input_field.setFont(QFont('Segoe UI', 10))
        self.input_field.setPlaceholderText("Type your command or question...")
        self.input_field.setStyleSheet("""
            QLineEdit {
                background-color: #1b2b44;
                color: #eef4fc;
                border: 2px solid #365789;
                padding: 10px;
                border-radius: 6px;
                selection-background-color: #5b92e5;
            }
            QLineEdit:focus {
                border: 2px solid #5b92e5;
            }
        """)
        self.input_field.returnPressed.connect(self.send_message)
        
        send_btn = QPushButton('Send')
        send_btn.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        send_btn.setMinimumWidth(100)
        send_btn.setStyleSheet("""
            QPushButton {
                background-color: #5b92e5;
                color: #ffffff;
                border: none;
                padding: 10px 25px;
                border-radius: 6px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #6b9ce7;
            }
            QPushButton:pressed {
                background-color: #4874b7;
            }
        """)
        send_btn.clicked.connect(self.send_message)
        
        input_layout.addWidget(self.input_field)
        input_layout.addWidget(send_btn)
        left_layout.addLayout(input_layout)
        
        # Action buttons (for confirmation)
        action_layout = QHBoxLayout()
        action_layout.setSpacing(8)
        
        self.confirm_btn = QPushButton('✓ Confirm Action')
        self.confirm_btn.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.confirm_btn.setMinimumWidth(140)
        self.confirm_btn.setStyleSheet("""
            QPushButton {
                background-color: #4874b7;
                color: #eef4fc;
                border: none;
                padding: 10px 20px;
                border-radius: 6px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #5b92e5;
            }
            QPushButton:pressed {
                background-color: #3f66a0;
            }
            QPushButton:disabled {
                background-color: #243a5b;
                color: #7ba7ea;
            }
        """)
        self.confirm_btn.clicked.connect(self.confirm_action)
        self.confirm_btn.setEnabled(False)
        
        self.reject_btn = QPushButton('Reject')
        self.reject_btn.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.reject_btn.setMinimumWidth(120)
        self.reject_btn.setStyleSheet("""
            QPushButton {
                background-color: #f44336;
                color: #ffffff;
                border: none;
                padding: 10px 20px;
                border-radius: 6px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #ef5350;
            }
            QPushButton:pressed {
                background-color: #c62828;
            }
            QPushButton:disabled {
                background-color: #243a5b;
                color: #7ba7ea;
            }
        """)
        self.reject_btn.clicked.connect(self.reject_action)
        self.reject_btn.setEnabled(False)
        
        action_layout.addWidget(self.confirm_btn)
        action_layout.addWidget(self.reject_btn)
        action_layout.addStretch()
        left_layout.addLayout(action_layout)
        
        # Status bar
        self.status_label = QLabel('Ready')
        self.status_label.setFont(QFont('Segoe UI', 9))
        self.status_label.setStyleSheet("color: #8cb2ec; padding: 8px; background-color: #1b2b44; border-radius: 4px;")
        left_layout.addWidget(self.status_label)
        
        # Right side - Action History Panel
        right_layout = QVBoxLayout()
        right_layout.setSpacing(10)
        
        history_header = QLabel('Action History')
        history_header.setFont(QFont('Segoe UI', 14, QFont.Weight.Bold))
        history_header.setStyleSheet("color: #5b92e5; margin-bottom: 5px;")
        right_layout.addWidget(history_header)
        
        self.history_display = QTextEdit()
        self.history_display.setReadOnly(True)
        self.history_display.setFont(QFont('Segoe UI', 9))
        self.history_display.setMaximumWidth(300)
        self.history_display.setStyleSheet("""
            QTextEdit {
                background-color: #0d1621;
                color: #dee9f9;
                border: 2px solid #243a5b;
                padding: 8px;
                border-radius: 6px;
                line-height: 1.4;
            }
        """)
        right_layout.addWidget(self.history_display)
        
        clear_history_btn = QPushButton('Clear History')
        clear_history_btn.setFont(QFont('Segoe UI', 9))
        clear_history_btn.setStyleSheet("""
            QPushButton {
                background-color: #243a5b;
                color: #8cb2ec;
                border: none;
                padding: 6px 12px;
                border-radius: 4px;
            }
            QPushButton:hover {
                background-color: #365789;
            }
        """)
        clear_history_btn.clicked.connect(self.clear_history)
        right_layout.addWidget(clear_history_btn)
        
        # Add both layouts to main layout
        main_layout.addLayout(left_layout, stretch=3)
        main_layout.addLayout(right_layout, stretch=1)
        
        main_widget.setLayout(main_layout)
        
        # Set background with gradient effect
        main_widget.setStyleSheet("background-color: #090e16;")
        
    def add_to_history(self, action, status, details=""):
        """Add an action to the history panel"""
        from datetime import datetime
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        status_icon = "✅" if status == "success" else "" if status == "error" else "⏳"
        status_color = "#7ee787" if status == "success" else "#f85149" if status == "error" else "#8cb2ec"
        
        entry = {
            "timestamp": timestamp,
            "action": action,
            "status": status,
            "details": details
        }
        self.action_history.append(entry)
        
        # Update history display
        history_text = f'<div style="margin-bottom: 8px; padding: 6px; background-color: #121d2d; border-radius: 4px; border-left: 3px solid {status_color};">'
        history_text += f'<span style="color: #8cb2ec; font-size: 8pt;">{timestamp}</span><br>'
        history_text += f'<span style="color: {status_color};">{status_icon}</span> <span style="color: #dee9f9; font-weight: bold;">{action}</span>'
        if details:
            history_text += f'<br><span style="color: #7ba7ea; font-size: 8pt;">{details[:50]}...</span>'
        history_text += '</div>'
        
        self.history_display.moveCursor(QTextCursor.MoveOperation.End)
        self.history_display.insertHtml(history_text)
        self.history_display.moveCursor(QTextCursor.MoveOperation.End)
    
    def clear_history(self):
        """Clear the action history"""
        self.action_history.clear()
        self.history_display.clear()
        self.print_to_chat("History cleared.\n")
        
    def on_stream_token(self, token):
        """Handle incoming streaming tokens"""
        self.streaming_response += token
        # Update the chat display in real-time
        if not self.is_streaming:
            self.is_streaming = True
            self.print_to_chat("Bluebird AI: ")
        self.chat_display.insertPlainText(token)
        self.chat_display.moveCursor(QTextCursor.MoveOperation.End)
    
    def on_stream_complete(self):
        """Handle completion of streaming response"""
        self.is_streaming = False
        self.print_to_chat("\n\n")
        self.setEnabled(True)
        self.status_label.setText("Ready")
        self.input_field.setFocus()
        self.streaming_response = ""
        
    def print_to_chat(self, text):
        self.chat_display.insertPlainText(text)
        self.chat_display.moveCursor(QTextCursor.MoveOperation.End)
        
    def send_message(self):
        user_input = self.input_field.text().strip()
        if not user_input:
            return
        
        self.input_field.clear()
        self.print_to_chat(f"You: {user_input}\n\n")
        self.status_label.setText("Thinking...")
        self.setEnabled(False)
        
        # Run AI query in thread
        thread = Thread(target=self.query_ai, args=(user_input,), daemon=True)
        thread.start()
    
    def query_ai(self, user_input):
        try:
            # Build context from recent conversation
            context_messages = [{"role": "system", "content": SYSTEM_PROMPT}]
            
            # Add recent conversation history (last 5 exchanges)
            for msg in self.conversation_history[-10:]:  # Last 10 messages (5 exchanges)
                context_messages.append(msg)
            
            # Add context about last search results if available
            if self.last_search_results:
                context_info = "Recent search results: "
                for filename, path in self.last_search_results.items():
                    context_info += f"{filename} found at {path}; "
                context_messages.append({"role": "system", "content": context_info})
            
            # Add current user input
            context_messages.append({"role": "user", "content": user_input})
            
            # Try streaming response first
            stream = ollama.chat(
                model="qwen2.5-coder:3b",
                messages=context_messages,
                stream=True
            )
            
            full_response = ""
            for chunk in stream:
                if 'message' in chunk and 'content' in chunk['message']:
                    token = chunk['message']['content']
                    full_response += token
                    self.signals.stream_token.emit(token)
            
            # Store in conversation history
            self.conversation_history.append({"role": "user", "content": user_input})
            self.conversation_history.append({"role": "assistant", "content": full_response})
            
            # Check if response is JSON action
            # Strip markdown code blocks if present (```json ... ``` or ``` ... ```)
            cleaned_response = full_response.strip()
            
            # More aggressive markdown stripping
            # Handle ```json\n{...}\n``` format
            if '```json' in cleaned_response or '```\n{' in cleaned_response or cleaned_response.startswith('```'):
                # Extract JSON from markdown code blocks
                import re
                # Try to find JSON within code blocks
                json_match = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', cleaned_response, re.DOTALL)
                if json_match:
                    cleaned_response = json_match.group(1).strip()
                else:
                    # Fallback: remove all ``` markers
                    lines = cleaned_response.split('\n')
                    # Remove first line if it contains ```
                    if lines and '```' in lines[0]:
                        lines = lines[1:]
                    # Remove last line if it contains ```
                    if lines and '```' in lines[-1]:
                        lines = lines[:-1]
                    cleaned_response = '\n'.join(lines).strip()
            
            try:
                action_obj = json.loads(cleaned_response)
                # Verify it has an "action" key to be a valid action
                if isinstance(action_obj, dict) and "action" in action_obj:
                    # If it's an action, handle it differently
                    self.signals.stream_complete.emit()
                    self.signals.response_ready.emit(json.dumps(action_obj, indent=2), True)
                else:
                    # Not a valid action object, treat as conversation
                    self.signals.stream_complete.emit()
            except json.JSONDecodeError:
                # It's a regular conversation response
                self.signals.stream_complete.emit()
        except Exception as e:
            self.signals.stream_token.emit(f"\nError: {str(e)}\n")
            self.signals.stream_complete.emit()
    
    def interpret_output(self, command, output):
        """Ask AI to interpret command output"""
        try:
            interpretation_prompt = f"The user ran this command: {command}\n\nThe output was:\n{output}\n\nPlease explain what this output means in simple, natural language."
            response = ollama.chat(
                model="qwen2.5-coder:3b",
                messages=[
                    {"role": "system", "content": "You are a helpful Linux assistant. Explain command outputs clearly and concisely."},
                    {"role": "user", "content": interpretation_prompt}
                ]
            )
            self.signals.interpretation_ready.emit(response['message']['content'])
        except Exception as e:
            self.signals.interpretation_ready.emit(f"Error interpreting output: {str(e)}")
    
    def on_response_ready(self, response, is_action):
        self.setEnabled(True)
        
        if is_action:
            try:
                self.pending_action = json.loads(response)
                self.pending_confirmation = True
                self.print_to_chat(f"Proposed action:\n{response}\n\n")
                self.print_to_chat("Review the action above. Click 'Confirm Action' or 'Reject' to continue.\n\n")
                self.status_label.setText("Action pending confirmation")
                self.confirm_btn.setEnabled(True)
                self.reject_btn.setEnabled(True)
            except:
                self.print_to_chat(f"Bluebird AI: {response}\n\n")
                self.status_label.setText("Ready")
        else:
            self.print_to_chat(f"Bluebird AI: {response}\n\n")
            self.status_label.setText("Ready")
        
        self.input_field.setFocus()
    
    def on_interpretation_ready(self, interpretation):
        """Handle the AI's interpretation of command output"""
        self.setEnabled(True)
        self.print_to_chat(f"Bluebird AI: {interpretation}\n\n")
        self.status_label.setText("Ready")
        self.input_field.setFocus()
    
    def confirm_action(self):
        if self.pending_action:
            action = self.pending_action.get("action")
            if action not in ACTIONS:
                self.print_to_chat(f" Unknown action: {action}\n\n")
                self.add_to_history(action, "error", "Unknown action")
            else:
                self.print_to_chat(f"▶ Running: {action}\n")
                try:
                    result = ACTIONS[action](**{k:v for k,v in self.pending_action.items() if k!="action"})

                    if isinstance(result, dict):
                        if "error" in result:
                            self.print_to_chat(f" Error: {result['error']}\n\n")
                            self.add_to_history(action, "error", result['error'])
                        elif action == "execute_command":
                            self.print_to_chat(f"Command Output:\n")
                            if result.get("stdout"):
                                self.print_to_chat(f"{result['stdout']}\n")
                            if result.get("stderr"):
                                self.print_to_chat(f"Errors: {result['stderr']}\n")
                            
                            self.add_to_history(action, "success", self.pending_action.get("command", ""))
                            
                            if result.get("stdout") or result.get("stderr"):
                                self.print_to_chat("Interpreting results...\n")
                                self.status_label.setText("Interpreting...")
                                output_text = result.get("stdout", "") + result.get("stderr", "")
                                thread = Thread(
                                    target=self.interpret_output, 
                                    args=(self.pending_action.get("command"), output_text), 
                                    daemon=True
                                )
                                thread.start()
                                return
                            self.print_to_chat("\n")
                        elif action == "search_package":
                            self.print_to_chat(f"Package Search Results ('{result.get('query')}'):\n")
                            self.print_to_chat(f"Manager: {result.get('manager')}\n\n")
                            self.print_to_chat(result.get('results', 'No results') + "\n\n")
                            self.add_to_history(action, "success", f"Search: {result.get('query')}")
                        elif action == "list_installed_packages":
                            self.print_to_chat(f"Installed Packages ({result.get('manager')}):\n")
                            self.print_to_chat(f"Total count: {result.get('count', 0)}\n\n")
                            self.print_to_chat(result.get('packages', 'No packages') + "\n\n")
                            self.add_to_history(action, "success", f"{result.get('count', 0)} packages")
                        elif "status" in result and result["status"] == "success":
                            self.print_to_chat(f"{result.get('message', 'Action completed!')}\n\n")
                            self.add_to_history(action, "success", result.get('message', ''))
                        elif action == "get_system_info":
                            # Format system info conversationally
                            cpu = result.get('cpu_percent', 0)
                            ram_used = result.get('ram_used_gb', 0)
                            ram_total = result.get('ram_total_gb', 0)
                            ram_percent = result.get('ram_percent', 0)
                            disk_used = result.get('disk_used_gb', 0)
                            disk_total = result.get('disk_total_gb', 0)
                            disk_percent = result.get('disk_percent', 0)
                            cpu_count = result.get('cpu_count', 0)
                            
                            # CPU interpretation
                            if cpu < 20:
                                cpu_status = "very light usage - your system is idle"
                            elif cpu < 50:
                                cpu_status = "moderate usage - normal activity"
                            elif cpu < 80:
                                cpu_status = "high usage - working hard"
                            else:
                                cpu_status = "very high usage - near maximum capacity"
                            
                            # RAM interpretation
                            if ram_percent < 40:
                                ram_status = "comfortable - plenty of memory available"
                            elif ram_percent < 70:
                                ram_status = "normal - typical multitasking level"
                            elif ram_percent < 90:
                                ram_status = "getting full - consider closing some apps"
                            else:
                                ram_status = "very high - you might experience slowdowns"
                            
                            # Disk interpretation
                            if disk_percent < 60:
                                disk_status = "plenty of space remaining"
                            elif disk_percent < 80:
                                disk_status = "space is getting used but still comfortable"
                            elif disk_percent < 90:
                                disk_status = "running low on space - consider cleaning up"
                            else:
                                disk_status = "critically low - clean up files soon"
                            
                            self.print_to_chat(f"📊 Here's your system status:\n\n")
                            self.print_to_chat(f"CPU: Your {cpu_count}-core processor is at {cpu}% - that's {cpu_status}.\n\n")
                            self.print_to_chat(f"RAM: You're using {ram_used} GB out of {ram_total} GB ({ram_percent}%) - {ram_status}.\n\n")
                            self.print_to_chat(f"Disk: {disk_used} GB used out of {disk_total} GB ({disk_percent}%) - {disk_status}.\n")
                            
                            if 'battery_percent' in result:
                                battery = result['battery_percent']
                                plugged = result.get('battery_plugged', False)
                                if plugged:
                                    self.print_to_chat(f"\nBattery: {battery}% and charging.\n")
                                else:
                                    if battery > 50:
                                        self.print_to_chat(f"\nBattery: {battery}% - you're good for a while.\n")
                                    elif battery > 20:
                                        self.print_to_chat(f"\nBattery: {battery}% - consider plugging in soon.\n")
                                    else:
                                        self.print_to_chat(f"\nBattery: {battery}% - plug in now!\n")
                            
                            self.print_to_chat("\n")
                            self.add_to_history(action, "success", "System info retrieved")
                        elif action == "get_file_permissions":
                            self.print_to_chat("File Permissions:\n")
                            for key, value in result.items():
                                self.print_to_chat(f"  • {key}: {value}\n")
                            self.print_to_chat("\n")
                            self.add_to_history(action, "success", result.get('path', ''))
                        elif action == "list_directory":
                            self.print_to_chat("Directory Contents:\n")
                            if result.get("directories"):
                                self.print_to_chat("  Directories:\n")
                                for item in result["directories"][:10]:
                                    self.print_to_chat(f"     {item['name']}\n")
                            if result.get("files"):
                                self.print_to_chat("  Files:\n")
                                for item in result["files"][:10]:
                                    self.print_to_chat(f"     {item['name']}\n")
                            self.print_to_chat("\n")
                            self.add_to_history(action, "success", self.pending_action.get('dirpath', ''))
                        elif action == "read_file":
                            self.print_to_chat("File Contents:\n")
                            self.print_to_chat(result.get("content", "No content") + "\n\n")
                            self.add_to_history(action, "success", self.pending_action.get('filepath', ''))
                        elif action == "list_processes":
                            self.print_to_chat("🔧 Running Processes (Top 20 by CPU):\n")
                            for proc in result.get("processes", []):
                                self.print_to_chat(f"  • PID {proc['pid']}: {proc['name']} - CPU: {proc['cpu_percent']}% | RAM: {proc['memory_percent']}%\n")
                            self.print_to_chat(f"\nTotal processes: {result.get('total_count', 0)}\n\n")
                            self.add_to_history(action, "success", f"{result.get('total_count', 0)} processes")
                        elif action == "get_process_info":
                            self.print_to_chat(f"Process Info (PID {self.pending_action.get('pid')}):\n")
                            for key, value in result.items():
                                self.print_to_chat(f"  • {key}: {value}\n")
                            self.print_to_chat("\n")
                            self.add_to_history(action, "success", f"PID {self.pending_action.get('pid')}")
                        elif action == "kill_process":
                            self.print_to_chat(f"{result.get('message', 'Process terminated')}\n\n")
                            self.add_to_history(action, "success", f"PID {self.pending_action.get('pid')}")
                        elif action == "detect_package_manager":
                            self.print_to_chat("Available Package Managers:\n")
                            for manager in result.get("available_managers", {}).keys():
                                self.print_to_chat(f"  ✓ {manager}\n")
                            self.print_to_chat("\n")
                            self.add_to_history(action, "success", "Package managers detected")
                        elif action == "install_package":
                            if result.get("status") == "pending":
                                # Show what will be executed
                                self.print_to_chat(f"  Package Installation:\n")
                                self.print_to_chat(f"  Package: {result.get('package')}\n")
                                self.print_to_chat(f"  Manager: {result.get('manager')}\n")
                                self.print_to_chat(f"  Command: {result.get('command')}\n\n")
                                
                                if result.get('needs_gui_auth'):
                                    self.print_to_chat("A system authentication dialog will appear. Please enter your password.\n")
                                
                                self.print_to_chat("⚡ Executing command (this may take a moment)...\n")
                                
                                # Execute the command with longer timeout for package operations
                                try:
                                    exec_result = subprocess.run(
                                        result.get('command'),
                                        shell=True,
                                        capture_output=True,
                                        text=True,
                                        timeout=120  # 2 minutes for package operations
                                    )
                                    
                                    if exec_result.returncode == 0:
                                        self.print_to_chat(f"Output:\n{exec_result.stdout[:1000] if exec_result.stdout else 'Installation completed successfully'}\n")
                                        if exec_result.stderr:
                                            self.print_to_chat(f"Info: {exec_result.stderr[:500]}\n")
                                        self.print_to_chat("Package installation completed!\n\n")
                                        self.add_to_history(action, "success", result.get('package'))
                                    else:
                                        error_msg = exec_result.stderr[:500] if exec_result.stderr else "Installation failed"
                                        self.print_to_chat(f" Error: {error_msg}\n\n")
                                        self.add_to_history(action, "error", error_msg)
                                except subprocess.TimeoutExpired:
                                    self.print_to_chat(" Operation timed out (>2 minutes)\n\n")
                                    self.add_to_history(action, "error", "Timeout")
                                except Exception as e:
                                    self.print_to_chat(f" Error: {str(e)}\n\n")
                                    self.add_to_history(action, "error", str(e))
                        elif action == "remove_package":
                            if result.get("status") == "pending":
                                self.print_to_chat(f"  Package Removal:\n")
                                self.print_to_chat(f"  Package: {result.get('package')}\n")
                                self.print_to_chat(f"  Manager: {result.get('manager')}\n")
                                self.print_to_chat(f"  Command: {result.get('command')}\n\n")
                                
                                if result.get('needs_gui_auth'):
                                    self.print_to_chat("A system authentication dialog will appear. Please enter your password.\n")
                                
                                self.print_to_chat("Executing command...\n")
                                
                                try:
                                    exec_result = subprocess.run(
                                        result.get('command'),
                                        shell=True,
                                        capture_output=True,
                                        text=True,
                                        timeout=60
                                    )
                                    
                                    if exec_result.returncode == 0:
                                        self.print_to_chat(f"Output:\n{exec_result.stdout[:1000] if exec_result.stdout else 'Removal completed successfully'}\n")
                                        if exec_result.stderr:
                                            self.print_to_chat(f"Info: {exec_result.stderr[:500]}\n")
                                        self.print_to_chat("Package removal completed!\n\n")
                                        self.add_to_history(action, "success", result.get('package'))
                                    else:
                                        error_msg = exec_result.stderr[:500] if exec_result.stderr else "Removal failed"
                                        self.print_to_chat(f" Error: {error_msg}\n\n")
                                        self.add_to_history(action, "error", error_msg)
                                except subprocess.TimeoutExpired:
                                    self.print_to_chat(" Operation timed out\n\n")
                                    self.add_to_history(action, "error", "Timeout")
                                except Exception as e:
                                    self.print_to_chat(f" Error: {str(e)}\n\n")
                                    self.add_to_history(action, "error", str(e))
                        elif action == "update_system":
                            if result.get("status") == "pending":
                                self.print_to_chat(f"System Update:\n")
                                self.print_to_chat(f"  Manager: {result.get('manager')}\n")
                                self.print_to_chat(f"  Command: {result.get('command')}\n\n")
                                
                                if result.get('needs_gui_auth'):
                                    self.print_to_chat("🔐 A system authentication dialog will appear. Please enter your password.\n")
                                
                                self.print_to_chat("⚡ Executing system update (this may take several minutes)...\n")
                                
                                try:
                                    exec_result = subprocess.run(
                                        result.get('command'),
                                        shell=True,
                                        capture_output=True,
                                        text=True,
                                        timeout=300  # 5 minutes for system updates
                                    )
                                    
                                    if exec_result.returncode == 0:
                                        self.print_to_chat(f"Output:\n{exec_result.stdout[:1000] if exec_result.stdout else 'System update completed successfully'}\n")
                                        if exec_result.stderr:
                                            self.print_to_chat(f"Info: {exec_result.stderr[:500]}\n")
                                        self.print_to_chat("System update completed!\n\n")
                                        self.add_to_history(action, "success", "System updated")
                                    else:
                                        error_msg = exec_result.stderr[:500] if exec_result.stderr else "Update failed"
                                        self.print_to_chat(f" Error: {error_msg}\n\n")
                                        self.add_to_history(action, "error", error_msg)
                                except subprocess.TimeoutExpired:
                                    self.print_to_chat(" Operation timed out (>5 minutes)\n\n")
                                    self.add_to_history(action, "error", "Timeout")
                                except Exception as e:
                                    self.print_to_chat(f"Error: {str(e)}\n\n")
                                    self.add_to_history(action, "error", str(e))
                        else:
                            self.print_to_chat(f"Action completed!\n\n")
                            self.add_to_history(action, "success", "")
                    elif isinstance(result, list):
                        # For search results
                        self.print_to_chat("📁 Search Results:\n")
                        for match in result:
                            self.print_to_chat(f"  • {match}\n")
                            # Store the last search result for context
                            filename = self.pending_action.get('filename', '')
                            if filename:
                                self.last_search_results[filename] = match
                        self.print_to_chat("\n")
                        self.add_to_history(action, "success", f"{len(result)} matches")
                except Exception as e:
                    self.print_to_chat(f"Error executing action: {str(e)}\n\n")
                    self.add_to_history(action, "error", str(e))
        
        self.pending_action = None
        self.pending_confirmation = False
        self.confirm_btn.setEnabled(False)
        self.reject_btn.setEnabled(False)
        self.status_label.setText("Ready")
        self.input_field.setFocus()
    
    def reject_action(self):
        self.print_to_chat("Action rejected.\n\n")
        self.add_to_history(self.pending_action.get("action", "unknown"), "rejected", "User rejected")
        self.pending_action = None
        self.pending_confirmation = False
        self.confirm_btn.setEnabled(False)
        self.reject_btn.setEnabled(False)
        self.status_label.setText("Ready")
        self.input_field.setFocus()

# ---------- RUN APPLICATION ----------
def main():
    """Main entry point for the application"""
    app = QApplication(sys.argv)
    window = DesktopAssistantGUI()
    window.show()
    sys.exit(app.exec())

if __name__ == '__main__':
    main()
