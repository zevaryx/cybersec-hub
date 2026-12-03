(function(){
  var errs=[]; window.addEventListener('error',function(e){errs.push(String(e.message)+' @'+e.filename+':'+e.lineno)});
  var ce=console.error; console.error=function(){errs.push('console.error: '+[].map.call(arguments,String).join(' '));ce.apply(console,arguments)};
  function tag(){return (/[?&]tag=([^&]+)/.exec(location.search)||[])[1]||'x'}
  function send(r){fetch('/__report?tag='+tag(),{method:'POST',body:JSON.stringify(r)})}
  function measure(){
    var res={tag:tag(),w:innerWidth,h:innerHeight,mode:document.documentElement.className,errors:errs,slides:[]};
    var slides=[].slice.call(document.querySelectorAll('.slide'));
    if(/mode-slides/.test(document.documentElement.className)){
      var i=0;(function next(){
        if(i>=slides.length){res.errors=errs;send(res);return}
        var s=slides[i]; location.hash='#'+s.id;
        setTimeout(function(){
          var b=s.querySelector('.slide-body'); var r={id:s.id};
          if(b){r.over=b.scrollHeight-b.clientHeight; r.overX=b.scrollWidth-b.clientWidth;}
          r.slideOver=s.scrollHeight-s.clientHeight;
          res.slides.push(r); i++; next();
        },120);
      })();
    } else {
      var de=document.documentElement; res.docOverX=de.scrollWidth-de.clientWidth;
      slides.forEach(function(s){
        var r={id:s.id,wide:[]}; s.querySelectorAll('*').forEach(function(el){var bb=el.getBoundingClientRect(); if(bb.right>innerWidth+1&&bb.width>0&&getComputedStyle(el).position!=='fixed') r.wide.push(el.tagName+'.'+el.className+':'+Math.round(bb.right-innerWidth))});
        r.wide=r.wide.slice(0,4); res.slides.push(r);
      });
      send(res);
    }
  }
  window.addEventListener('load',function(){setTimeout(measure,1500)});
})();
