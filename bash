for i in {1..254}; do
    ping -c 1 -W 1 192.168.1.$i > /dev/null && echo "192.168.1.$i is up"
done


