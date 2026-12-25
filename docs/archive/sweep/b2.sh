. ./lib.sh
t dotnet 200 mcr.microsoft.com/dotnet/runtime:8.0 mcr.microsoft.com/dotnet/runtime:8.0 dotnet --info &
t elixir 200 elixir:1.17-alpine elixir:1.17-alpine elixir -e 'IO.puts 1+1' &
t pip 300 python:3.12-slim python:3.12-slim sh -c 'pip install --no-cache-dir requests && python -c "import requests;print(requests.__version__)"' &
t ubuntu 300 ubuntu:24.04 ubuntu:24.04 sh -c 'apt-get update && apt-get install -y curl && curl -sI https://example.com | head -3' &
t fedora 400 fedora:41 fedora:41 dnf -y install which &
t arch 400 archlinux archlinux sh -c 'pacman -Sy --noconfirm --disable-download-timeout which && which which' &
t suse 400 opensuse/leap opensuse/leap zypper -n in which &
t amzn 300 amazonlinux:2023 amazonlinux:2023 sh -c 'dnf -y install which && which which' &
wait
