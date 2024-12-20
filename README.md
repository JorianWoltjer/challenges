# My CTF Challenges

This repository hold a collection of all Capture The Flag challenges I've made for public events. Each event has its own directory with challenges. Challenges all include source code and a `solve/` folder with a writeup and solve script. 

Any challenge can be started with the following command inside its directory (assuming you have [Docker](https://www.docker.com/)):

```sh
docker compose up --build
```

For a fully authentic experience, each challenge also has a `release.sh` script that packs the challenge into ZIP files including a "*_handout.zip" file containing what will be given to players as source code.

## Events

#### [1337UP LIVE CTF 2024](1337up-live-2024)

https://ctftime.org/event/2446

* [Web - Global Backups](1337up-live-2024/global-backups): 1 solve (server-side, Bun Shell globbing, Express sessions, Argument Injection)
* [Crypto - Conversationalist](1337up-live-2024/conversationalist): 20 solves (cocoon encryption, AES-GCM, nonce-reuse)

---

#### [Intigriti Monthly XSS Challenges](intigriti-xss)

https://www.intigriti.com/researchers/hackademy/xss-challenges

* [December 2024: Fireplace Generator](intigriti-xss/1224-fireplace-generator): 15 solves (CodeIgniter 3, caching format, Mutation XSS, filter bypass)
  * Community writeups: [gg0h](https://gg0h.github.io/2024/12/18/Intigriti-1224-Challenge/), [darorck](https://darorck.com/blog/intigriti-1224-challenge-by-jorian/), [s3bsrt](https://gist.github.com/sebastianosrt/8d9ac79a988af47cbbabcaad2f36327f), [siss3l](https://gist.github.com/Siss3l/a2b8de456cc9fbd9fefa4536b69aed69), [sudi](https://sudistark.github.io/2024/12/19/Intigriti-XSS-Challenge-Dec-2024-Solution.html)

---
