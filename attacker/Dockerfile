FROM ubuntu:22.04
RUN apt-get update && \
    apt-get install -y nmap hydra dnsutils openssh-client sshpass iputils-ping && \
    rm -rf /var/lib/apt/lists/*
COPY passwords.txt /root/passwords.txt
