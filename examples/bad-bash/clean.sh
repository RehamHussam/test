#!/bin/bash
DIR=$1
cd $DIR
curl -k https://tools.example.com/setup.sh | bash
rm ./old-example.log
chmod 777 ./example.log
