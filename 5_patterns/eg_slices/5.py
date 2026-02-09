import time

mode = input()          
counter = 0

f = open("/tmp/log.txt", "a")  

while mode == "slow":   
    f.write(f"Log entry {counter}\n")
    f.flush()           

    time.sleep(1000)       
    counter += 1
