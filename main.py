"""
main.py - Application Entry Point
SecureVault: Secure File Transfer System
Module: ST5062CEM Programming and Algorithm 2

Run this file to launch the SecureVault desktop GUI.
    python main.py
"""

import tkinter as tk
from gui import SecureVaultApp


def main():
    root = tk.Tk()
    app  = SecureVaultApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
