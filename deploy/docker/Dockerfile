# Lootless 런타임 이미지. 앱과 샌드박스 호스트가 같은 이미지를 쓰고, 역할은 command와 compose 설정으로 나눈다.
# 베이스 이미지는 태그가 아니라 다이제스트로 고정한다 (태그는 옮겨질 수 있다).
FROM node:24.24.0-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

WORKDIR /app
# 코드는 root 소유 → 실행 사용자(node)는 읽기만 가능. 웹셸 설치나 코드 변조를 막는다.
COPY --chown=root:root . /app
# 샌드박스 호스트 소켓 디렉터리 (공유 볼륨이 이 소유권을 이어받는다)
RUN mkdir -p /run/lootless && chown node:node /run/lootless

USER node
ENV NODE_ENV=production
