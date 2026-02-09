import os

user = input()

if user == "admin":
    os.system("rm -rf /temp/admin_data")