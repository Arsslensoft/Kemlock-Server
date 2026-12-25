const net=require('net'),fs=require('fs');
net.createServer(c=>{let data=false,buf='';c.write('220 sink\r\n');c.on('error',()=>{});c.on('data',b=>{buf+=b;let i;while((i=buf.indexOf('\r\n'))>=0){const l=buf.slice(0,i);buf=buf.slice(i+2);
 if(data){if(l==='.'){data=false;c.write('250 ok\r\n')}fs.appendFileSync('mail.log',l+'\n');continue}
 const u=l.toUpperCase();if(u.startsWith('EHLO'))c.write('250-sink\r\n250 8BITMIME\r\n');else if(u==='DATA'){data=true;c.write('354 go\r\n')}else if(u==='QUIT'){c.write('221 bye\r\n');c.end()}else c.write('250 ok\r\n')}})}).listen(2525,'127.0.0.1');
