@echo off
setlocal DisableDelayedExpansion
set "GET_OFFSETS_SETUP_DIR=%~dp0"
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $exe=Join-Path $env:GET_OFFSETS_SETUP_DIR 'get-offsets.exe'; if (-not (Test-Path -LiteralPath $exe)) { throw 'Extraia o ZIP inteiro antes de configurar.' }; $config=@{mcpServers=@{'get-offsets'=@{command=$exe;args=@()}}}; $json=$config | ConvertTo-Json -Depth 5; $file=Join-Path $env:GET_OFFSETS_SETUP_DIR 'mcp.json'; [System.IO.File]::WriteAllText($file,$json,[System.Text.UTF8Encoding]::new($false)); Write-Host ''; Write-Host 'Nome: get-offsets'; Write-Host 'Tipo: Local (comando stdio)'; Write-Host 'Comando e argumentos:'; Write-Host ([char]34+$exe+[char]34); Write-Host ''; Write-Host 'Pasta de trabalho: deixe vazio'; Write-Host 'Variaveis de ambiente: deixe vazio'; Write-Host ('JSON gerado: '+$file)"
if errorlevel 1 echo Falha ao gerar a configuracao. Confira se a pasta permite gravacao.
pause
