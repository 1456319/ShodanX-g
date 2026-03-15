#!/bin/bash
find "[SOURCE MATERIAL HERE]/src/app" -type f -name "*.ts" -exec sed -i -E 's/^[[:space:]]*\/\/?[[:space:]]*console\.log\(.*//g' {} +
