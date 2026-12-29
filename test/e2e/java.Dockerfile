# SPDX-License-Identifier: GPL-3.0-or-later
FROM docker.io/library/eclipse-temurin:21-jdk
ADD --checksum=sha256:b1050081b14bb7a3a7e55a4d3ef01b5dcfabc453b4573a4fc019767191d5f4e0 https://repo1.maven.org/maven2/com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar /lib/
ADD --checksum=sha256:67543f0736fc422ae927ed0e504b98bc5e269fda0d3500579337cb713da28412 https://repo1.maven.org/maven2/com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar /lib/
ADD --checksum=sha256:55e989c512b80907799f854309f3bc7782c5b3d13932442d0379d5c472711504 https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/1.9.10/kotlin-stdlib-1.9.10.jar /lib/
COPY java/Caller.java /src/Caller.java
RUN javac -cp '/lib/*' -d /app /src/Caller.java
ENTRYPOINT ["java", "-cp", "/app:/lib/*", "Caller"]
