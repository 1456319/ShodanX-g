#!/bin/bash
find "\[SOURCE MATERIAL HERE\]/src/app" -type f -name "*.ts" -exec sed -i 's/^[ \t]*console\.log(.*);//g' {} +
