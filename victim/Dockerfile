FROM ubuntu:22.04
RUN apt-get update && \
    apt-get install -y openssh-server rsyslog && \
    rm -rf /var/lib/apt/lists/*
RUN mkdir -p /var/run/sshd && \
    useradd -m -s /bin/bash alice && \
    echo 'alice:sunshine1' | chpasswd && \
    sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    sed -i '/imklog/d' /etc/rsyslog.conf
CMD ["sh", "-c", "rsyslogd; exec /usr/sbin/sshd -D"]
