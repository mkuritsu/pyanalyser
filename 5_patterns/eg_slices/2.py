import sqlite3

connection = sqlite3.connect('example.db')
cursor = connection.cursor()

user = input("Enter your username: ")
query = f"SELECT * FROM users WHERE username = '{user}'"
cursor.execute(query)