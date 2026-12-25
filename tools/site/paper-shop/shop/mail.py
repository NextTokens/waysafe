import smtplib
from email.message import EmailMessage


def send(to, subject, text):
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = "shop@paper-shop.example", to, subject
    message.set_content(text)
    with smtplib.SMTP("localhost") as server:
        server.send_message(message)
