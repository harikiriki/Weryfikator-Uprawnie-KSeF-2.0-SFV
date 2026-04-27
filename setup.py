from cx_Freeze import setup, Executable
import sys

base = None
if sys.platform == "win32":
    base = "Win32GUI"

build_exe_options = {
    "packages": ["customtkinter", "pandas", "openpyxl", "py7zr", "requests", "dotenv"],
    "excludes": []
}

setup(
    name="Aplikacja KSeF - samofakturowanie PROD",
    version="2.1",
    description="Weryfikator Uprawnień KSeF PROD",
    options={"build_exe": build_exe_options},
    executables=[Executable("KSeF_App.py", base=base)] 
)